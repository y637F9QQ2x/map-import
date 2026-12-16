"""Mapping a map's addresses onto the open view, and checking how well each mapping fits.

A map lists addresses as the linker placed them.  The view may sit
elsewhere: a rebased PE, a position-independent ELF loaded at a non-zero
base, a firmware image loaded at another address.  :func:`candidates`
proposes deltas (none, preferred base to image base, the most common delta
between equally named sections, RVA plus image base, a manual offset) and
measures each on a deterministic sample of at most 20,000 symbols: the share
that lands inside the view's segments, and the share of functions that land
in executable segments.  :func:`choose` picks one; :func:`resolve` applies it
(and resolves Microsoft ``segment:offset`` locations through section names,
which no delta moves).
"""

from __future__ import annotations

import bisect
from collections import Counter
from dataclasses import dataclass
from functools import partial
from itertools import compress
from operator import attrgetter, itemgetter
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from .errors import AnalysisCancelled
from .model import FUNCTION, MapSymbol, ParsedMap
from .text import Limits

__all__ = ["AS_LISTED", "AUTO", "SEMANTICS", "Mapping", "Region", "ResolvedSymbol", "ViewLayout", "ViewSection",
           "candidates", "choose", "resolve", "sample"]

AUTO = "auto"
AS_LISTED = "as-listed"
SEMANTICS = ("code", "rodata", "rwdata", "external", "default")
#: Share of sampled symbols that must land in the view before automatic mode trusts a mapping.
CERTAIN = 0.5
#: Share of sampled functions in executable segments that also earns trust (a firmware view without its RAM) ...
CODE_CERTAIN = 0.9
#: ... when at least this many functions were sampled.
MIN_CODE_SAMPLE = 8
#: Weight of "functions land in executable segments" in a candidate's score.
CODE_WEIGHT = 0.25
_POLL = 1024

MappingRequest = Union[str, int]


@dataclass(frozen=True, slots=True)
class Region:
    """A segment of the view: ``[start, end)`` and its read/write/execute flags."""

    start: int
    end: int
    r: bool = True
    w: bool = False
    x: bool = False


@dataclass(frozen=True, slots=True)
class ViewSection:
    name: str
    start: int
    end: int
    semantics: str = "default"


@dataclass(frozen=True, slots=True)
class ViewLayout:
    """What the importer needs to know about the view (built from Binary Ninja by the adapter)."""

    start: int
    end: int
    image_base: Optional[int]
    address_size: int
    thumb_capable: bool
    regions: Tuple[Region, ...]
    sections: Tuple[ViewSection, ...] = ()
    starts: Tuple[int, ...] = ()
    section_starts: Tuple[int, ...] = ()

    @classmethod
    def build(cls, start: int, end: int, image_base: Optional[int], address_size: int, thumb_capable: bool,
              regions: Sequence[Region], sections: Sequence[ViewSection] = ()) -> "ViewLayout":
        """A layout with regions and sections sorted by address (empty ones dropped)."""
        if address_size not in (1, 2, 4, 8):
            raise ValueError("address_size must be 1, 2, 4 or 8")
        ordered = tuple(sorted((r for r in regions if r.end > r.start), key=lambda r: (r.start, r.end)))
        named = tuple(sorted((s for s in sections if s.end > s.start), key=lambda s: (s.start, s.end, s.name)))
        return cls(start, end, image_base, address_size, thumb_capable, ordered, named,
                   tuple(r.start for r in ordered), tuple(s.start for s in named))

    @property
    def mask(self) -> int:
        return (1 << (8 * self.address_size)) - 1

    def region_at(self, address: int) -> Optional[Region]:
        index = bisect.bisect_right(self.starts, address) - 1
        if index >= 0 and address < self.regions[index].end:  # the region starting last at or below the address
            return self.regions[index]
        for position in range(index - 1, max(index - 4, -1), -1):  # overlapping segments: look a little back
            region = self.regions[position]
            if region.start <= address < region.end:
                return region
        return None

    def section_at(self, address: int) -> Optional[ViewSection]:
        index = bisect.bisect_right(self.section_starts, address) - 1
        for position in range(index, max(index - 4, -1), -1):
            section = self.sections[position]
            if section.start <= address < section.end:
                return section
        return None


@dataclass(frozen=True, slots=True)
class Mapping:
    """One way to map the map's addresses onto the view, and how well it fits the sample."""

    strategy: str
    delta: int
    inside: float
    code_ok: float
    sampled: int
    detail: str
    functions: int = 0

    @property
    def score(self) -> float:
        return self.inside + CODE_WEIGHT * self.code_ok

    @property
    def code_trusted(self) -> bool:
        """Nearly all of enough sampled functions land in executable segments."""
        return self.functions >= MIN_CODE_SAMPLE and self.code_ok >= CODE_CERTAIN


@dataclass(frozen=True, slots=True)
class ResolvedSymbol:
    """A symbol and its address in the view (``None``: not representable in the view's address width)."""

    address: Optional[int]
    symbol: MapSymbol


def sample(symbols: Sequence[MapSymbol], limit: int) -> List[MapSymbol]:
    """At most ``limit`` symbols, evenly spread over the file (deterministic)."""
    count = len(symbols)
    if count <= limit:
        return list(symbols)
    step = count / limit
    return [symbols[int(index * step)] for index in range(limit)]


class _Locator:
    """Resolves Microsoft ``segment:offset`` locations through the view's sections.

    A segment takes the start of the view section named like one of its
    contributions (``.text$mn`` is listed as ``.text``; the contribution at the
    lowest offset that has a namesake wins).  When no name fits and the map
    has as many segments as the view has sections, segments map to sections
    in address order.
    """

    def __init__(self, parsed: ParsedMap, layout: ViewLayout) -> None:
        by_segment: Dict[int, List[Tuple[int, str]]] = {}
        for section in parsed.sections:
            if section.number is not None:
                by_segment.setdefault(section.number, []).append((section.offset or 0, section.name))
        view: Dict[str, ViewSection] = {}
        for section in layout.sections:
            view.setdefault(section.name, section)
        self.base: Dict[int, int] = {}
        for number, names in by_segment.items():
            for _offset, name in sorted(names):
                found = view.get(name)
                if found is not None:
                    self.base[number] = found.start
                    break
        numbers = sorted(by_segment)
        if numbers and len(numbers) == len(layout.sections):
            for number, section in zip(numbers, layout.sections):
                self.base.setdefault(number, section.start)

    def resolve(self, location: Optional[Tuple[int, int]]) -> Optional[int]:
        if location is None:
            return None
        base = self.base.get(location[0])
        return None if base is None else base + location[1]


def _section_delta(parsed: ParsedMap, layout: ViewLayout) -> Optional[Tuple[int, int]]:
    """The most common ``view start - map start`` over equally named sections, and how many agree."""
    view: Dict[str, int] = {}
    for section in layout.sections:
        view.setdefault(section.name, section.start)
    votes: Counter = Counter()
    for section in parsed.sections:
        if section.start is not None and section.name in view:
            votes[view[section.name] - section.start] += 1
    if not votes:
        return None
    delta, count = min(votes.items(), key=lambda item: (-item[1], abs(item[0]), item[0]))
    return delta, count


#: ``(address, is function, already a view address)`` of one sampled symbol.
_Point = Tuple[Optional[int], bool, bool]


def _points(parsed: ParsedMap, layout: ViewLayout, limits: Limits) -> List[_Point]:
    """The points of the sampled symbols."""
    locator = _Locator(parsed, layout)
    return [_point(symbol, locator) for symbol in sample(parsed.symbols, limits.sample)]


def _point(symbol: MapSymbol, locator: _Locator) -> _Point:
    if symbol.address is not None:
        return symbol.address, symbol.kind == FUNCTION, False
    return locator.resolve(symbol.location), symbol.kind == FUNCTION, True


def _region_of(layout: ViewLayout, delta: int, mask: int, point: _Point) -> Optional[Region]:
    """The view region ``point`` lands in under ``delta`` (``None``: outside the view or the address width)."""
    address, _function, located = point
    if address is None or address > mask:
        return None
    return layout.region_at(address if located else (address + delta) & mask)


def _evaluate(points: List[_Point], layout: ViewLayout, strategy: str, delta: int, detail: str,
              should_cancel: Optional[Callable[[], bool]] = None) -> Mapping:
    """``delta`` measured on ``points``; the counting runs in C over the regions found."""
    land = partial(_region_of, layout, delta, layout.mask)
    regions: List[Optional[Region]] = []
    for start in range(0, len(points), _POLL):
        if should_cancel is not None and should_cancel():
            raise AnalysisCancelled("cancelled while checking the address mappings")
        regions.extend(map(land, points[start:start + _POLL]))
    is_function = list(map(itemgetter(1), points))
    count = len(points)
    inside = count - regions.count(None)
    functions = sum(is_function)
    code_ok = sum(map(attrgetter("x"), filter(None, compress(regions, is_function))))
    return Mapping(strategy, delta, inside / count if count else 0.0, code_ok / functions if functions else 0.0,
                   count, detail, functions)


def _largest_listed(points: List[_Point]) -> Optional[int]:
    """The largest address listed as is (not resolved through a section) among ``points``, or ``None``."""
    return max((address for address, _function, located in points if not located and address is not None),
               default=None)


def candidates(parsed: ParsedMap, layout: ViewLayout, manual: Optional[int] = None, limits: Limits = Limits(),
               should_cancel: Optional[Callable[[], bool]] = None) -> Tuple[Mapping, ...]:
    """Every mapping worth trying, each measured on the sample (``none`` always comes first).

    ``should_cancel`` is asked every 1024 sampled symbols of every candidate.
    """
    points = _points(parsed, layout, limits)
    proposals: List[Tuple[str, int, str]] = [("none", 0, "addresses as listed")]
    deltas = {0}
    if parsed.preferred_base is not None and layout.image_base is not None:
        delta = layout.image_base - parsed.preferred_base
        if delta not in deltas:
            deltas.add(delta)
            proposals.append(("preferred-base", delta, f"preferred load address {parsed.preferred_base:#x} moved to "
                                                       f"the image base {layout.image_base:#x}"))
    matched = _section_delta(parsed, layout)
    if matched is not None and matched[0] not in deltas:
        deltas.add(matched[0])
        proposals.append(("section-match", matched[0], f"{matched[1]} equally named sections agree"))
    largest = _largest_listed(points)
    base = layout.image_base if layout.image_base is not None else layout.start
    if largest is not None and base and largest < layout.end - layout.start and base not in deltas:
        deltas.add(base)
        proposals.append(("rva", base, f"addresses read as offsets from {base:#x}"))
    if manual is not None:
        proposals.append(("manual", manual, "offset given by hand"))
    return tuple(_evaluate(points, layout, strategy, delta, detail, should_cancel)
                 for strategy, delta, detail in proposals)


def choose(cands: Sequence[Mapping], request: MappingRequest = AUTO) -> Tuple[Mapping, bool]:
    """The mapping to use and whether it is trusted.

    ``AS_LISTED`` and a manual offset are the operator's choice (always
    trusted).  ``AUTO`` takes the best score (ties prefer ``none``) when it
    places at least half of the sample in the view, or when at least 90% of
    its sampled functions (8 or more) land in executable segments (a firmware
    image loaded without the RAM its map lists).  Otherwise it takes the
    best-scoring mapping that places at least half of the sample in the view.
    When no mapping qualifies, the best score comes back untrusted (for the
    report) and nothing is applied.
    """
    if not cands:
        raise ValueError("no candidate mappings")
    if request == AS_LISTED:
        return next(c for c in cands if c.strategy == "none"), True
    if isinstance(request, int) and not isinstance(request, bool):
        manual = [c for c in cands if c.strategy == "manual"]
        if not manual:
            raise ValueError("the candidates were computed without the manual offset")
        return manual[0], True
    if request != AUTO:
        raise ValueError(f"unknown mapping request {request!r}")
    order = {id(c): index for index, c in enumerate(cands)}

    def rank(c: Mapping) -> Tuple[float, bool, int]:
        return c.score, c.strategy == "none", -order[id(c)]

    best = max(cands, key=rank)
    if best.inside >= CERTAIN or best.code_trusted:
        return best, True
    placing = [c for c in cands if c.inside >= CERTAIN]
    if placing:
        return max(placing, key=rank), True
    return best, False


def resolve(parsed: ParsedMap, mapping: Mapping, layout: ViewLayout,
            should_cancel: Optional[Callable[[], bool]] = None) -> Tuple[Tuple[ResolvedSymbol, ...], int]:
    """Every symbol at its view address under ``mapping``, and the number whose location could not be resolved.

    The delta is applied modulo the address width; an address the width
    cannot hold resolves to ``None`` (counted later as outside the view).
    ``segment:offset`` locations resolve through :class:`_Locator` (no delta).
    """
    move = partial(_resolve_one, _Locator(parsed, layout), mapping.delta, layout.mask)
    symbols = parsed.symbols
    resolved: List[Optional[ResolvedSymbol]] = []
    for start in range(0, len(symbols), _POLL):
        if should_cancel is not None and should_cancel():
            raise AnalysisCancelled("cancelled while mapping addresses")
        resolved.extend(map(move, symbols[start:start + _POLL]))
    unresolved = resolved.count(None)
    return tuple(filter(None, resolved)), unresolved


def _resolve_one(locator: _Locator, delta: int, mask: int, symbol: MapSymbol) -> Optional[ResolvedSymbol]:
    """``symbol`` at its view address, or ``None`` when its ``segment:offset`` location cannot be resolved."""
    listed = symbol.address
    if listed is not None:
        return ResolvedSymbol((listed + delta) & mask if listed <= mask else None, symbol)
    address = locator.resolve(symbol.location)
    if address is None:
        return None
    return ResolvedSymbol(address if address <= mask else None, symbol)
