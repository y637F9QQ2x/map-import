"""What to do at each address: one primary symbol, its kind, variable size and Thumb flag; then per-address decisions.

:func:`build_plan` keeps the symbols that land in the view, picks one
primary symbol per address (function before data before label before
unknown, then a stated size, then global before weak before local, then file
order; the other names are aliases) and settles its kind.  On a view that
can hold Thumb code, a function at an odd address (lld maps and ``nm``
lists print the Thumb bit) is a Thumb function at the even address.
:func:`decide` compares a planned symbol with what the view already has:
user names, imports and existing data variables are never overwritten,
automatic names are replaced only when allowed, and names an earlier import
applied (and nobody changed since) are replaced by the new map's names.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from itertools import groupby, islice
from operator import itemgetter
from types import MappingProxyType
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .errors import AnalysisCancelled
from .model import (DATA, DATA_TYPES, FUNCTION, GLOBAL, LABEL, LOCAL, SCALAR_TYPES, SECTION_CODE, SECTION_DATA,
                    UNKNOWN, WEAK, MapSymbol, clean_name, kind_from_section, split_signature)
from .rebase import Region, ResolvedSymbol, ViewLayout
from .text import Limits

__all__ = ["KEPT_OUTCOMES", "OUTCOMES", "WRITE_OUTCOMES", "Decision", "Existing", "Plan", "PlanOptions",
           "PlannedSymbol", "Tally", "build_plan", "decide", "kept_tag_text"]

MAX_ALIASES = 16
MAX_EXAMPLES = 50
MAX_KEPT_ROWS = 200
#: Longest text of a "Map Name Kept" tag.
MAX_TAG_TEXT = 1024
_POLL = 1024
_KIND_RANK = MappingProxyType({FUNCTION: 0, DATA: 1, LABEL: 2, UNKNOWN: 3})
_BINDING_RANK = MappingProxyType({GLOBAL: 0, WEAK: 1, LOCAL: 2})
OUTCOMES = ("name", "rename-auto", "rename-import", "unchanged", "kept-user", "kept-auto", "kept-import")
KEPT_OUTCOMES = ("kept-user", "kept-auto", "kept-import")
#: Outcomes that write the map's name.
WRITE_OUTCOMES = ("name", "rename-auto", "rename-import")
#: Symbol classes of :class:`Existing`.
SYMBOL_CLASSES = ("function", "data", "import", "label", "other")


@dataclass(frozen=True, slots=True)
class PlanOptions:
    create_functions: bool = True
    define_variables: bool = True
    replace_auto: bool = True
    include_local: bool = True
    tag_kept: bool = True


@dataclass(frozen=True, slots=True)
class PlannedSymbol:
    """The primary symbol at one address and what it becomes in the view."""

    address: int
    name: str
    short: str
    kind: str
    var_size: Optional[int]
    data_type: Optional[str]
    thumb: bool
    binding: str
    origin: str
    aliases: Tuple[str, ...]
    line: int


@dataclass(frozen=True, slots=True)
class Plan:
    items: Tuple[PlannedSymbol, ...]
    outside: int = 0
    unresolved: int = 0
    aliases_total: int = 0
    overlay_conflicts: int = 0
    downgraded: int = 0
    dropped_locals: int = 0
    outside_examples: Tuple[Tuple[str, Optional[int]], ...] = ()
    alias_examples: Tuple[Tuple[int, str, Tuple[str, ...]], ...] = ()
    overlay_examples: Tuple[Tuple[int, Tuple[str, ...]], ...] = ()


def _priority(item: ResolvedSymbol) -> Tuple[int, int, int, int]:
    symbol = item.symbol
    return (_KIND_RANK.get(symbol.kind, 3), 0 if symbol.size else 1, _BINDING_RANK.get(symbol.binding, 2),
            symbol.line)


def _kind(symbol: MapSymbol, address: int, layout: ViewLayout) -> str:
    """The stated kind, else the map's section name, the view's section semantics, then the segment flags."""
    if symbol.kind != UNKNOWN:
        return symbol.kind
    named = kind_from_section(symbol.section)
    if named == SECTION_CODE:
        return FUNCTION
    if named == SECTION_DATA:
        return DATA
    section = layout.section_at(address)
    if section is not None:
        if section.semantics == "code":
            return FUNCTION
        if section.semantics in ("rodata", "rwdata"):
            return DATA
        if section.semantics == "external":
            return LABEL
    region = layout.region_at(address)
    if region is None:
        return LABEL
    if region.x and not region.w:
        return FUNCTION
    if not region.x:
        return DATA
    return LABEL


def _variable_size(symbol: MapSymbol, address: int, region: Region, limits: Limits) -> Optional[int]:
    """The size of the variable at ``address`` (inside ``region``), or ``None`` when unknown or not fitting."""
    size = symbol.size
    if size is None and symbol.data_type in SCALAR_TYPES:
        size = DATA_TYPES[symbol.data_type]
    if size is None or not 0 < size <= limits.max_var_size or address + size > region.end:
        return None
    return size


def _thumb_bit(item: ResolvedSymbol, address: int, layout: ViewLayout) -> ResolvedSymbol:
    """A function at an odd ``address`` of a Thumb-capable view, as a Thumb function at the even address.

    Maps and lists that print ``st_value`` (lld, ``nm``, ``System.map``)
    keep the Thumb bit; armlink, IAR and TI readers already cleared it.
    """
    if item.symbol.thumb:
        return item
    even = address & ~1
    region = layout.region_at(even)
    if region is None or not region.x or _kind(item.symbol, even, layout) != FUNCTION:
        return item
    return ResolvedSymbol(even, replace(item.symbol, thumb=True))


#: (address, symbol, the view region holding it) of a symbol that lands in the view.
_Placed = Tuple[int, ResolvedSymbol, Region]


@dataclass(slots=True)
class _Counts:
    """What :func:`build_plan` counts and collects examples of on its way (one instance per plan)."""

    outside: int = 0
    dropped: int = 0
    aliases_total: int = 0
    conflicts: int = 0
    downgraded: int = 0
    outside_examples: List[Tuple[str, Optional[int]]] = field(default_factory=list)
    alias_examples: List[Tuple[int, str, Tuple[str, ...]]] = field(default_factory=list)
    overlay_examples: List[Tuple[int, Tuple[str, ...]]] = field(default_factory=list)


def build_plan(resolved: Iterable[ResolvedSymbol], layout: ViewLayout, options: PlanOptions = PlanOptions(), *,
               unresolved: int = 0, limits: Limits = Limits(),
               should_cancel: Optional[Callable[[], bool]] = None) -> Plan:
    """One :class:`PlannedSymbol` per address inside the view, sorted by address.

    ``should_cancel`` is asked before every 1024 symbols, then every 1024
    addresses.  The per-symbol loops live in short helpers (:func:`_place`,
    :func:`_pick`), which keeps them cheap under line tracing as well.
    """
    def poll() -> None:
        if should_cancel is not None and should_cancel():
            raise AnalysisCancelled("cancelled while planning")

    counts = _Counts()
    inside = _place(resolved, layout, options.include_local, poll, counts)
    items = _pick(inside, layout, limits, poll, counts)
    return Plan(tuple(items), counts.outside, unresolved, counts.aliases_total, counts.conflicts, counts.downgraded,
                counts.dropped, tuple(counts.outside_examples), tuple(counts.alias_examples),
                tuple(counts.overlay_examples))


def _place(resolved: Iterable[ResolvedSymbol], layout: ViewLayout, include_local: bool, poll: Callable[[], None],
           counts: _Counts) -> List[_Placed]:
    """The symbols that land in the view with their regions, sorted by address (Thumb bits settled first)."""
    region_at = layout.region_at
    thumb_capable = layout.thumb_capable
    inside: List[_Placed] = []
    iterator = iter(resolved)
    for block in iter(lambda: list(islice(iterator, _POLL)), []):
        poll()
        for item in block:
            if not include_local and item.symbol.binding == LOCAL:
                counts.dropped += 1
                continue
            address = item.address
            if address is not None and address & 1 and thumb_capable:
                item = _thumb_bit(item, address, layout)
                address = item.address
            region = region_at(address) if address is not None else None
            if region is None:
                _outside(item, counts)
                continue
            inside.append((address, item, region))
    inside.sort(key=itemgetter(0))
    return inside


def _outside(item: ResolvedSymbol, counts: _Counts) -> None:
    counts.outside += 1
    if len(counts.outside_examples) < MAX_EXAMPLES:
        counts.outside_examples.append((item.symbol.name, item.address))


def _pick(inside: List[_Placed], layout: ViewLayout, limits: Limits, poll: Callable[[], None],
          counts: _Counts) -> List[PlannedSymbol]:
    """One planned symbol per address of ``inside`` (sorted by address); ``poll`` is called every 1024 addresses."""
    items: List[PlannedSymbol] = []
    for index, (address, placed) in enumerate(groupby(inside, key=itemgetter(0))):
        if index % _POLL == 0:
            poll()
        group = list(placed)
        if len(group) == 1:  # the common case: one symbol at this address
            picked: Optional[Tuple[MapSymbol, List[str]]] = (group[0][1].symbol, [])
        else:
            picked = _primary([entry[1] for entry in group], address, counts)
        if picked is not None:
            items.append(_planned(picked[0], picked[1], address, group[0][2], layout, limits, counts))
    return items


def _primary(group: List[ResolvedSymbol], address: int, counts: _Counts) -> Optional[Tuple[MapSymbol, List[str]]]:
    """The primary symbol of several at one address and the other names (its aliases).

    ``None`` when they belong to different overlays (counted as a conflict).
    """
    overlays = {item.symbol.overlay for item in group if item.symbol.overlay is not None}
    if len(overlays) > 1:
        counts.conflicts += 1
        if len(counts.overlay_examples) < MAX_EXAMPLES:
            counts.overlay_examples.append((address, tuple(sorted(item.symbol.name for item in group))[:MAX_ALIASES]))
        return None
    group.sort(key=_priority)
    primary = group[0].symbol
    names: List[str] = []
    seen = {primary.name}
    for item in group[1:]:
        if item.symbol.name not in seen:
            seen.add(item.symbol.name)
            names.append(item.symbol.name)
    counts.aliases_total += len(names)
    if names and len(counts.alias_examples) < MAX_EXAMPLES:
        counts.alias_examples.append((address, primary.name, tuple(names[:MAX_ALIASES])))
    return primary, names


def _planned(primary: MapSymbol, names: List[str], address: int, region: Region, layout: ViewLayout, limits: Limits,
             counts: _Counts) -> PlannedSymbol:
    """``primary`` at ``address`` as a planned symbol: its kind settled (a function outside code is a label)."""
    kind = primary.kind if primary.kind != UNKNOWN else _kind(primary, address, layout)
    if kind == FUNCTION and not region.x:
        kind = LABEL
        counts.downgraded += 1
    var_size = _variable_size(primary, address, region, limits) if kind == DATA else None
    thumb = primary.thumb and layout.thumb_capable and kind == FUNCTION
    return PlannedSymbol(address, primary.name, split_signature(primary.name)[0], kind, var_size, primary.data_type,
                         thumb, primary.binding, primary.origin, tuple(names[:MAX_ALIASES]), primary.line)


@dataclass(frozen=True, slots=True)
class Existing:
    """What the view has at an address before the import.

    ``symbol_class`` is one of ``function``, ``data``, ``import``,
    ``label``, ``other`` or ``None`` (no symbol); ``names`` holds every
    spelling of the existing name (raw, full and short).  ``imported`` says
    that the user symbol there still carries the name an earlier import
    applied; ``kept_tags`` holds the texts of the "Map Name Kept" tags
    already at the address.
    """

    symbol_name: Optional[str] = None
    symbol_auto: bool = False
    symbol_class: Optional[str] = None
    has_function: bool = False
    has_variable: bool = False
    names: Tuple[str, ...] = ()
    imported: bool = False
    kept_tags: Tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Decision:
    outcome: str
    create_function: bool = False
    define_variable: bool = False
    tag: bool = False


def kept_tag_text(item: PlannedSymbol, existing: Existing) -> str:
    """The text of the "Map Name Kept" tag for a kept user name (one line, at most 1024 characters)."""
    text, truncated = clean_name(f"map name: {item.name} (kept: {existing.symbol_name})"[:MAX_TAG_TEXT * 4 + 16],
                                 MAX_TAG_TEXT)
    return text + ("..." if truncated else "")


def decide(item: PlannedSymbol, existing: Existing, options: PlanOptions = PlanOptions(), *,
           functions_possible: bool = True) -> Decision:
    """The outcome at ``item.address`` given ``existing`` (see the module docstring for the rules).

    A kept user name is tagged unless an identical tag is already there, so
    importing the same map again adds nothing.
    """
    if existing.symbol_class == "import":
        return Decision("kept-import")
    if existing.symbol_name is None:
        outcome = "name"
    elif item.name == existing.symbol_name or item.name in existing.names or item.short in existing.names:
        outcome = "unchanged"
    elif existing.symbol_auto:
        outcome = "rename-auto" if options.replace_auto else "kept-auto"
    elif existing.imported:
        outcome = "rename-import"
    else:
        outcome = "kept-user"
    user = outcome == "kept-user"
    create_function = (item.kind == FUNCTION and options.create_functions and functions_possible
                       and not existing.has_function and not user)
    define_variable = (item.kind == DATA and options.define_variables and item.var_size is not None
                       and not existing.has_variable and not user)
    tag = user and options.tag_kept and kept_tag_text(item, existing) not in existing.kept_tags
    return Decision(outcome, create_function, define_variable, tag)


@dataclass
class Tally:
    """Counts of one import (or preview) and the first rows of kept names for the report."""

    counts: Dict[str, int] = field(default_factory=lambda: dict.fromkeys(OUTCOMES, 0))
    names: int = 0
    functions: int = 0
    variables: int = 0
    tags: int = 0
    errors: int = 0
    kept: List[Tuple[int, str, str, str]] = field(default_factory=list)

    def add(self, item: PlannedSymbol, existing: Existing, decision: Decision) -> None:
        self.counts[decision.outcome] = self.counts.get(decision.outcome, 0) + 1
        if decision.outcome in KEPT_OUTCOMES and len(self.kept) < MAX_KEPT_ROWS:
            self.kept.append((item.address, item.name, existing.symbol_name or "", decision.outcome))
