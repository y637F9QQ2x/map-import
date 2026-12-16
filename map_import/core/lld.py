"""LLVM lld ``-Map`` files for ELF targets.

Layout (64-bit; 32-bit targets print 8-digit address columns)::

                 VMA              LMA     Size Align Out     In      Symbol
              201000           201000      1a5    16 .text
              201000           201000       2a    16         main.o:(.text.main)
              201000           201000       2a     1                 main
              202000           202000        0     1 _end = .

Older lld (before LLVM 7) prints a left-justified ``Address Size Align Out
In Symbol`` header (no LMA column) over zero-padded address and size
columns.  The header fixes the number of numeric columns; the width of the
address column comes from the right-justified ``VMA`` heading, or for the
older layout from the first row's zero-padded address.  After the columns
the indentation tells the entry: 0 an output section or an assignment, 8 an
input section ``file:(section)``, a byte command or an assignment, 16 a
symbol whose size column is its ``st_size``.  Assignments become labels;
``.eh_frame`` CIE/FDE pieces and Arm/AArch64/RISC-V mapping symbols (``$a``,
``$t``, ``$d``, ``$x``) are skipped.  The map does not say whether a symbol
is local, so every symbol is read as global.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Iterable, List, Optional, Tuple

from .gnuld import assignment_name, non_allocated
from .model import (DATA, FUNCTION, LABEL, SECTION_CODE, SECTION_DATA, UNKNOWN, Collector, is_mapping_symbol,
                    kind_from_section)
from .text import parse_dec, parse_hex

__all__ = ["HEADER", "TITLE", "parse"]

TITLE = "LLVM lld -Map"
HEADER = re.compile(r"\s*(VMA|Address)(\s+LMA)?\s+Size\s+Align\s+Out\s+In\s+Symbol\s*$")
_BYTE_COMMANDS = ("BYTE", "SHORT", "LONG", "QUAD", "SQUAD", "FILL")
#: The numeric columns (hexadecimal addresses and size, decimal alignment) and the one space after them.
_COLUMNS = MappingProxyType({
    4: re.compile(r" *([0-9A-Fa-f]{1,40}) +([0-9A-Fa-f]{1,40}) +([0-9A-Fa-f]{1,40}) +([0-9]{1,40})(?: |$)"),
    3: re.compile(r" *([0-9A-Fa-f]{1,40}) +([0-9A-Fa-f]{1,40}) +([0-9]{1,40})(?: |$)"),
})


def _kind(section: Optional[str]) -> str:
    kind = kind_from_section(section)
    if kind == SECTION_CODE:
        return FUNCTION
    if kind == SECTION_DATA:
        return DATA
    return UNKNOWN


def _columns(text: str, count: int) -> Optional[Tuple[List[str], str]]:
    """The ``count`` numeric columns and what follows the single space after them."""
    match = _COLUMNS[count].match(text)
    if match is None:
        return None
    return list(match.groups()), text[match.end():]


class _Reader:
    def __init__(self, collector: Collector) -> None:
        self.collector = collector
        self.columns = 0
        self.width: Optional[int] = 16
        self.out_name: Optional[str] = None
        self.out_skip = False
        self.in_name: Optional[str] = None
        self.in_origin = ""

    def header(self, text: str) -> bool:
        match = HEADER.match(text)
        if match is None:
            return False
        self.columns = 4 if match.group(2) else 3
        if match.group(1) == "Address" and match.start(1) == 0:
            self.width = None  # the older, left-justified header: the first row's zero-padded address tells
        else:
            self.width = 16 if match.end(1) >= 12 else 8
        return True

    def line(self, number: int, text: str) -> None:
        if not text.strip():
            return
        if self.header(text):
            return
        if not self.columns:
            return
        split = _columns(text, self.columns)
        if split is None:
            self.collector.skip()
            return
        tokens, rest = split
        if self.width is None:
            self.width = 16 if len(tokens[0]) > 8 else 8
        address = parse_hex(tokens[0], self.width)
        size = parse_hex(tokens[-2])
        if address is None or size is None or parse_dec(tokens[-1]) is None:
            self.collector.skip()
            return
        body = rest.strip()
        if not body:
            return
        indent = len(rest) - len(rest.lstrip(" "))
        if indent < 8:
            self.top(body, address, size, number)
        elif indent < 16:
            self.inner(body, address, number)
        elif is_mapping_symbol(body):
            self.collector.skip()
        elif not self.out_skip:
            section = self.in_name or self.out_name
            self.collector.symbol(body, address, kind=_kind(section), size=size or None, section=section,
                                  origin=self.in_origin, line=number)

    def top(self, body: str, address: int, size: int, number: int) -> None:
        name = assignment_name(body)
        if name is not None or body.startswith(".") and body[1:].lstrip().startswith("="):
            if name is not None:
                self.collector.symbol(name, address, kind=LABEL, line=number)
            return
        self.out_name = body
        self.out_skip = non_allocated(body)
        self.in_name = None
        self.in_origin = ""
        if not self.out_skip:
            self.collector.section(body, start=address, size=size, line=number)

    def inner(self, body: str, address: int, number: int) -> None:
        if body.startswith(_BYTE_COMMANDS):
            return
        name = assignment_name(body)
        if name is not None or body.startswith(".") and body[1:].lstrip().startswith("="):
            if name is not None and not self.out_skip:
                self.collector.symbol(name, address, kind=LABEL, section=self.out_name, line=number)
            return
        origin, sep, section = body.rpartition(":(")
        if not sep or not section.endswith(")"):
            self.in_name = None
            self.in_origin = ""
            return
        section = section[:-1]
        if "+0x" in section:  # an .eh_frame CIE or FDE piece
            self.in_name = None
            return
        self.in_name = section
        self.in_origin = origin


def parse(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector) -> None:
    reader = _Reader(collector)
    for number, raw in lines:
        text = collector.line(number, raw)
        if text is not None:
            reader.line(number, text)
