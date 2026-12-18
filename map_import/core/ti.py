"""TI linker map files (TI ARM, ARM Clang, MSP430, C2000, C6000, ARP32 and PRU linkers).

Only two parts are read.  ``SECTION ALLOCATION MAP`` gives the output
sections (a long name stands on its own line and the next line starts with
``*``)::

     output                                  attributes/
    section   page    origin      length       input sections
    --------  ----  ----------  ----------   ----------------
    .text      0    0000026c    000009c0
                      0000026c    0000037c     main.obj (.text:main)
    .bss       0    20000200    00000004     UNINITIALIZED

and ``GLOBAL SYMBOLS: SORTED BY Symbol Address`` gives the symbols, with a
page column on C2000::

    page  address   name
    ----  -------   ----
    0     003f4000  _c_int00

The alphabetical copy of the table is ignored.  A symbol's kind comes from
the output section that contains it, looked up once the whole file is read
(each section table is sorted once); when the map has a page column (C2000
program page 0 and data page 1 overlap in address), only sections of the
symbol's page are considered.  On Arm an odd address in a code section is a
Thumb function at the even address.  Linker constants are counted and
skipped: ``__TI_*``, ``__*_SIZE``, names starting with ``.`` and
``__name__`` bounds.  C2000 addresses are taken as listed (16-bit words).
"""

from __future__ import annotations

import bisect
import re
from array import array
from typing import Dict, Iterable, List, Optional, Tuple

from .model import DATA, FUNCTION, MAX_SECTION_NAME, SECTION_CODE, SECTION_DATA, UNKNOWN, Collector, kind_from_section
from .text import parse_hex

__all__ = ["TITLE", "linker_constant", "parse"]

TITLE = "TI linker map"
BANNERS = ("TI ARM Clang Linker", "TI ARM Linker", "MSP430 Linker", "TMS320C2000 Linker", "TMS320C6x Linker",
           "C2000 Linker", "C6000 Linker", "ARP32 Linker", "PRU Linker")
_SECTION = re.compile(r"(?P<name>\S+)\s+(?:(?P<page>[0-9]{1,3})\s+)?(?P<origin>[0-9A-Fa-f]{8,16})\s+"
                      r"(?P<length>[0-9A-Fa-f]{1,16})(?:\s.*)?$")
_SYMBOL = re.compile(r"(?:(?P<page>[0-9]{1,3})\s+)?(?P<addr>[0-9A-Fa-f]{8,16}|UNDEFED)\s+(?P<name>\S+)$")
_OTHER_HEADINGS = ("MEMORY CONFIGURATION", "SEGMENT ALLOCATION MAP", "MODULE SUMMARY", "LINKER GENERATED",
                   "GLOBAL DATA SYMBOLS", "GLOBAL SYMBOLS: SORTED ALPHABETICALLY", "FAR CALL TRAMPOLINES",
                   "LINKER GENERATED COPY TABLES", "LINKER GENERATED HANDLER TABLES", "CALLS IN ROM")


def linker_constant(name: str) -> bool:
    """Whether ``name`` is a value the linker defines (sizes, bounds, ``__TI_*`` internals), not a location."""
    return (name.startswith(("__TI_", "___TI_", ".")) or (name.startswith("__") and name.endswith("_SIZE"))
            or (len(name) > 4 and name.startswith("__") and name.endswith("__")))


#: Page number standing for "no page column".
NO_PAGE = -1
#: One output section: (page or NO_PAGE, start, end, name).
_Section = Tuple[int, int, int, str]


class _SectionIndex:
    """Output sections sorted once, per page and all together, for finding the section that holds an address."""

    def __init__(self, sections: List[_Section]) -> None:
        ordered = sorted(sections, key=lambda item: (item[1], item[2], item[0], item[3]))
        self.all = ([item[1] for item in ordered], ordered)
        groups: Dict[int, List[_Section]] = {}
        for item in ordered:
            groups.setdefault(item[0], []).append(item)
        self.pages = {page: ([item[1] for item in group], group) for page, group in groups.items()
                      if page != NO_PAGE}

    def find(self, page: int, address: int) -> Optional[str]:
        """The name of the section that holds ``address`` on ``page`` (any page when either side has none)."""
        if page == NO_PAGE or not self.pages:
            starts, items = self.all
        else:
            starts, items = self.pages.get(page, ([], []))
        position = bisect.bisect_right(starts, address) - 1
        # Overlapping sections (the same addresses on several pages): look a little back, as the view layout does.
        for index in range(position, max(position - 4, -1), -1):
            _page, start, end, name = items[index]
            if start <= address < end:
                return name
        return None


def parse(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector) -> None:
    state = "header"
    pending: Optional[str] = None
    sections: List[_Section] = []
    indices = array("Q")  # symbols to classify once every section is known
    pages = array("q")
    for number, raw in lines:
        text = collector.line(number, raw)
        if text is None:
            continue
        body = text.strip()
        if not body:
            continue
        if state == "header" and any(banner in body for banner in BANNERS):
            collector.arm_target = "TI ARM" in body
        if body.startswith("SECTION ALLOCATION MAP"):
            state = "sections"
            continue
        if body.startswith("GLOBAL SYMBOLS: SORTED BY Symbol Address"):
            state = "symbols"
            continue
        if body.startswith(_OTHER_HEADINGS) or (body.startswith("[") and body.endswith("symbols]")):
            state = "other"
            continue
        if state == "sections" and not text[:1].isspace():
            pending = _section(collector, body, pending, sections, number)
        elif state == "symbols":
            page = _symbol(collector, body, number)
            if page is not None:
                indices.append(collector.symbol_count - 1)
                pages.append(page)
    _classify(collector, _SectionIndex(sections), indices, pages)


def _section(collector: Collector, body: str, pending: Optional[str], sections: List[_Section],
             number: int) -> Optional[str]:
    match = _SECTION.match(body)
    if match is None:
        tokens = body.split()
        return tokens[0] if len(tokens) == 1 and not body.startswith("-") else None
    name = match.group("name")
    if name == "*":
        if pending is None:
            return None
        name = pending
    origin = parse_hex(match.group("origin"))
    length = parse_hex(match.group("length"))
    if origin is None or length is None:
        return None
    page = int(match.group("page")) if match.group("page") else NO_PAGE
    # Every symbol inside takes this name: clean it once here (as the section list keeps it), not once per symbol.
    name = collector.clean(name, MAX_SECTION_NAME)
    if collector.section(name, start=origin, size=length, line=number) and length:
        sections.append((page, origin, origin + length, name))
    return None


def _symbol(collector: Collector, body: str, number: int) -> Optional[int]:
    """Add one row of the symbol table with provisional kind; its page (or :data:`NO_PAGE`), ``None`` if skipped."""
    match = _SYMBOL.match(body)
    if match is None:
        if not body.startswith(("address", "page", "-")):
            collector.skip()
        return None
    name = match.group("name")
    if match.group("addr") == "UNDEFED":
        collector.skip()
        return None
    if linker_constant(name):
        collector.constant()
        return None
    address = parse_hex(match.group("addr"))
    if address is None:
        collector.skip()
        return None
    if not collector.symbol(name, address, kind=UNKNOWN, line=number):
        return None
    return int(match.group("page")) if match.group("page") else NO_PAGE


def _classify(collector: Collector, index: _SectionIndex, indices: "array[int]", pages: "array[int]") -> None:
    """Each symbol's section and kind; Thumb functions on Arm move to the even address.

    The kind of each section is worked out once (many symbols share a section).
    """
    kinds: Dict[Optional[str], Optional[str]] = {}
    for position, symbol_index in enumerate(indices):
        collector.poll()
        address = collector.symbol_at(symbol_index).address
        if address is None:
            continue
        section = index.find(pages[position], address)
        if section in kinds:
            kind = kinds[section]
        else:
            kind = kinds[section] = kind_from_section(section)
        if kind == SECTION_CODE:
            thumb = collector.arm_target and address & 1 == 1
            collector.amend(symbol_index, address=address & ~1 if thumb else address, kind=FUNCTION,
                            section=section, thumb=thumb)
        elif kind == SECTION_DATA:
            collector.amend(symbol_index, kind=DATA, section=section)
        elif section is not None:
            collector.amend(symbol_index, section=section)
