"""Which kind of map or symbol list a file is, from its first lines.

Linker maps are recognized by marker lines (``Publics by Value``,
``Linker script and memory map``, the lld column header, ``Image Symbol
Table``, ``*** ENTRY LIST``, TI banners, and the headings that open GNU ld
and armlink maps), each worth a few points; the best dialect with at least
3 points wins.  Without markers, every entry line votes on the grammar of
splat, decomp-toolkit and plain lists.

Formats this importer does not read are recognized first and declined with
:class:`UnsupportedFormat`: Delphi/C++Builder detailed maps, CodeWarrior
maps and x64dbg JSON databases (with a pointer to the tools that read
them), and Open Watcom maps.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import partial
from itertools import compress, repeat
from operator import contains
from types import MappingProxyType
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from . import armlink, decomp, gnuld, iar, lld, msvc, symlist, ti
from .errors import ParseError, UnsupportedFormat
from .model import Collector

__all__ = ["DIALECTS", "Detection", "detect", "parser_for", "title_of"]

DIALECTS: Tuple[Tuple[str, str], ...] = (
    ("msvc", msvc.TITLE), ("gnu-ld", gnuld.TITLE), ("lld", lld.TITLE), ("armlink", armlink.TITLE),
    ("iar", iar.TITLE), ("ti", ti.TITLE), ("splat", decomp.SPLAT_TITLE), ("dtk", decomp.DTK_TITLE),
    ("list", symlist.TITLE),
)
_TITLES = MappingProxyType(dict(DIALECTS))
_PARSERS = MappingProxyType({
    "msvc": msvc.parse, "gnu-ld": gnuld.parse, "lld": lld.parse, "armlink": armlink.parse, "iar": iar.parse,
    "ti": ti.parse, "splat": decomp.parse_splat, "dtk": decomp.parse_dtk, "list": symlist.parse,
})
_MARKERS = MappingProxyType({
    "msvc": (("Preferred load address is", 3), ("Publics by Value", 3), ("Rva+Base", 2), ("Timestamp is", 1),
             ("Static symbols", 1)),
    # The headings at the top of a map count on their own: the symbol table can start thousands of lines below
    # the detection window (archive member lists, discarded sections, cross references).
    "gnu-ld": (("Linker script and memory map", 4), ("Memory Configuration", 2), ("Discarded input sections", 3),
               ("Archive member included to satisfy reference by file", 3), ("Allocating common symbols", 1)),
    "armlink": (("Image Symbol Table", 4), ("Component: ARM Compiler", 3), ("Tool: armlink", 3),
                ("Section Cross References", 3), ("Removing Unused input sections from the image", 3),
                ("Memory Map of the image", 1), ("Execution Region", 1), ("Image component sizes", 1)),
    "iar": (("*** ENTRY LIST", 4), ("IAR ELF Linker", 3), ("*** PLACEMENT SUMMARY", 1), ("*** MODULE SUMMARY", 1)),
    "ti": (("GLOBAL SYMBOLS: SORTED BY Symbol Address", 4), ("SECTION ALLOCATION MAP", 1),
           ("MEMORY CONFIGURATION", 1)) + tuple((banner, 3) for banner in ti.BANNERS),
})
#: Points a marker dialect needs.
THRESHOLD = 3
_LLD_POINTS = 6

DELPHI_POINTER = ("Delphi and C++Builder detailed maps are read by Delphinja (github.com/psifertex/delphinja), "
                  "which applies them through its Delphi MAP debug-info parser.")
CODEWARRIOR_POINTER = ("CodeWarrior maps are read by the GameCube symbol map loader "
                       "(github.com/PistonMiner/binaryninja-gc-load-map); decomp-toolkit can also turn them into a "
                       "symbols.txt file, which this importer reads.")
X64DBG_POINTER = "x64dbg databases are read by x64dbgbinja (github.com/x64dbg/x64dbgbinja)."
WATCOM_POINTER = "Open Watcom maps are not supported by this importer."


@dataclass(frozen=True, slots=True)
class Detection:
    dialect: str
    title: str
    score: float
    evidence: Tuple[str, ...]


def title_of(dialect: str) -> str:
    return _TITLES[dialect]


def parser_for(dialect: str) -> Callable[[Iterable[Tuple[int, Optional[str]]], Collector], None]:
    """The reader of ``dialect`` (one of :data:`DIALECTS`)."""
    try:
        return _PARSERS[dialect]
    except KeyError:
        raise ValueError(f"unknown format {dialect!r}") from None


def supported_text() -> str:
    return ", ".join(title for _dialect, title in DIALECTS)


def _declined(lines: Sequence[str]) -> None:
    text_has = _Finder(lines)
    if text_has("Detailed map of segments") or text_has("ACBP=") or \
            (text_has("Publics by Name") and not text_has("Preferred load address is")):
        raise UnsupportedFormat("This is a Delphi or C++Builder map, which Symbol Map Import does not read. "
                                + DELPHI_POINTER, "delphi", DELPHI_POINTER)
    if text_has("Linker generated symbols:") or (text_has("section layout") and text_has("Starting")
                                                 and text_has("Virtual")):
        raise UnsupportedFormat("This is a CodeWarrior map, which Symbol Map Import does not read. "
                                + CODEWARRIOR_POINTER, "codewarrior", CODEWARRIOR_POINTER)
    first = next((line.strip() for line in lines if line.strip()), "")
    if first.startswith("{") and text_has('"module"') and any(
            text_has(key) for key in ('"labels"', '"functions"', '"comments"', '"bookmarks"', '"breakpoints"')):
        raise UnsupportedFormat("This is an x64dbg database, which Symbol Map Import does not read. "
                                + X64DBG_POINTER, "x64dbg", X64DBG_POINTER)
    if text_has("Watcom Linker"):
        raise UnsupportedFormat("This is an Open Watcom map. " + WATCOM_POINTER, "watcom", WATCOM_POINTER)


class _Finder:
    """``finder(text)``: whether any line contains ``text`` (answers are cached per text; the scan runs in C)."""

    def __init__(self, lines: Sequence[str]) -> None:
        self.lines = lines
        self.cache: dict = {}

    def __call__(self, needle: str) -> bool:
        if needle not in self.cache:
            self.cache[needle] = any(map(contains, self.lines, repeat(needle)))
        return self.cache[needle]


def _markers(lines: Sequence[str]) -> List[Tuple[int, str, Tuple[str, ...]]]:
    finder = _Finder(lines)
    scored = []
    for dialect, _title in DIALECTS:
        if dialect == "lld":
            header = next(filter(lld.HEADER.match, lines), None)
            if header is not None:
                scored.append((_LLD_POINTS, dialect, ("column header: " + " ".join(header.split()),)))
            continue
        points = 0
        evidence: List[str] = []
        for marker, weight in _MARKERS.get(dialect, ()):
            if finder(marker):
                points += weight
                evidence.append(marker)
        if points:
            scored.append((points, dialect, tuple(evidence)))
    return scored


def _grammar(lines: Sequence[str]) -> Optional[Detection]:
    stripped = list(map(str.strip, lines))
    bodies = list(compress(stripped, symlist.entry_mask(stripped)))  # neither blank nor a comment
    entries = len(bodies)
    if not entries:
        return None
    matches = list(filter(None, map(decomp.LINE.match, bodies)))
    decomp_lines = len(matches)
    if decomp_lines * 2 >= entries:
        dtk_votes = 0
        for match in matches:
            pairs, _flags = decomp.attributes(match.group("attrs"))
            if match.group("section") or pairs.get("type") in ("function", "object") or "scope" in pairs \
                    or "data" in pairs:
                dtk_votes += 1
        dialect = "dtk" if dtk_votes * 2 > decomp_lines else "splat"
        return Detection(dialect, _TITLES[dialect], 3.0 * decomp_lines / entries,
                         (f"{decomp_lines} of {entries} lines read 'name = address;'",))
    shape = symlist.vote(bodies)
    if shape is None:
        return None
    fitting = len(list(filter(None, map(partial(symlist.match_shape, shape), bodies))))
    if fitting * 2 < entries:
        return None
    return Detection("list", _TITLES["list"], 3.0 * fitting / entries,
                     (f"{fitting} of {entries} lines read as '{shape}'",))


def detect(head: Sequence[Optional[str]]) -> Detection:
    """The dialect of a file whose first lines are ``head`` (``None`` stands for an over-long line).

    Raises :class:`UnsupportedFormat` for a declined format and
    :class:`ParseError` when nothing is recognized.
    """
    lines = [line for line in head if line is not None]
    _declined(lines)
    scored = _markers(lines)
    if scored:
        order = {dialect: index for index, (dialect, _title) in enumerate(DIALECTS)}
        points, dialect, evidence = max(scored, key=lambda item: (item[0], -order[item[1]]))
        if points >= THRESHOLD:
            return Detection(dialect, _TITLES[dialect], float(points), evidence)
    found = _grammar(lines)
    if found is not None:
        return found
    raise ParseError("This file is not a map or symbol list that Symbol Map Import recognizes. Supported: "
                     + supported_text() + ". If it is one of them, choose it in the Format setting.")
