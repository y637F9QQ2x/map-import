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
symbol whose size column is its ``st_size``.  lld prints an assignment at
the location counter, not at the symbol's value, so only ``sym = .`` becomes
a label there and ``sym = <number>`` a label at that number; assignments of
any other expression (``ALIGN``, ``ORIGIN``, arithmetic) are counted as
link-time constants and skipped.
``.eh_frame`` CIE/FDE pieces and Arm/AArch64/RISC-V mapping symbols (``$a``,
``$t``, ``$d``, ``$x``) are skipped.  The map does not say whether a symbol
is local, so every symbol is read as global.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Iterable, List, Optional, Tuple

from .gnuld import assignment_name, non_allocated
from .model import (ADDRESS_LIMIT, DATA, FUNCTION, LABEL, MAX_ORIGIN, MAX_SECTION_NAME, SECTION_CODE, SECTION_DATA,
                    UNKNOWN, Collector, is_mapping_symbol, kind_from_section)
from .text import parse_dec, parse_hex

__all__ = ["HEADER", "TITLE", "assigned_value", "parse", "script_number"]

TITLE = "LLVM lld -Map"
HEADER = re.compile(r"\s*(VMA|Address)(\s+LMA)?\s+Size\s+Align\s+Out\s+In\s+Symbol\s*$")
_BYTE_COMMANDS = ("BYTE", "SHORT", "LONG", "QUAD", "SQUAD", "FILL")
#: ``PROVIDE (``, ``PROVIDE_HIDDEN (`` or ``HIDDEN (``, the name and ``=``; the expression and ``)`` follow.
_PROVIDE = re.compile(r"(?:PROVIDE_HIDDEN|PROVIDE|HIDDEN)\s*\(\s*[^\s=()]+\s*=")
#: ``name =`` (a plain assignment; ``+=`` and the other compound forms do not match).
_PLAIN_ASSIGN = re.compile(r"[^\s=()]+\s+=(?:\s|$)")
#: Size suffixes of decimal numbers in a linker script.
_SCALES = MappingProxyType({"K": 1024, "k": 1024, "M": 1024 * 1024, "m": 1024 * 1024})
#: The numeric columns (hexadecimal addresses and size, decimal alignment) and the one space after them.
_COLUMNS = MappingProxyType({
    4: re.compile(r" *([0-9A-Fa-f]{1,40}) +([0-9A-Fa-f]{1,40}) +([0-9A-Fa-f]{1,40}) +([0-9]{1,40})(?: |$)"),
    3: re.compile(r" *([0-9A-Fa-f]{1,40}) +([0-9A-Fa-f]{1,40}) +([0-9]{1,40})(?: |$)"),
})


def assigned_value(text: str, address: int) -> Optional[int]:
    """The value an assignment line of an lld map gives its symbol, or ``None`` when the map does not show it.

    lld prints the location counter before the assignment in the address
    column, so ``address`` is the value only for ``sym = .``; a plain number
    (``0x400``, ``42``, ``400h``, ``4K``) is its own value.  Any other
    expression (arithmetic, ``ALIGN``, ``ORIGIN``, a compound ``+=``) gives
    ``None``.
    """
    provide = _PROVIDE.match(text)
    if provide is not None:
        expression = text[provide.end():].strip()
        if not expression.endswith(")"):
            return None
        expression = expression[:-1].strip()
    else:
        plain = _PLAIN_ASSIGN.match(text)
        if plain is None:
            return None
        expression = text[plain.end():].strip()
    if expression == ".":
        return address
    value = script_number(expression)
    return value if value is not None and value < ADDRESS_LIMIT else None


def script_number(text: str) -> Optional[int]:
    """A number as an lld linker script writes it, or ``None``.

    ``0x`` hexadecimal, ``h``-suffixed hexadecimal, and decimal (a leading
    ``0`` is not octal) with an optional ``K`` (KiB) or ``M`` (MiB) suffix,
    as ld.lld 21 reads them: ``0400`` is 400, ``400h`` is 0x400, ``4K`` is
    4096.
    """
    if not text:
        return None
    if text[:2] in ("0x", "0X"):
        return parse_hex(text, suffix=False)
    last = text[-1]
    if last in "hH":
        return parse_hex(text[:-1], suffix=False)
    scale = _SCALES.get(last)
    if scale is not None:
        value = parse_dec(text[:-1])
        return value * scale if value is not None else None
    return parse_dec(text)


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
    """The map's state.

    The output and input section names and the input section's origin are
    shared by every symbol below them, so they are cleaned (and the symbol
    kind they give is worked out) once, when they are set, not once per symbol.
    """

    def __init__(self, collector: Collector) -> None:
        self.collector = collector
        self.columns = 0
        self.width: Optional[int] = 16
        self.out_name: Optional[str] = None
        self.out_kind = UNKNOWN
        self.out_skip = False
        self.in_name: Optional[str] = None
        self.in_kind = UNKNOWN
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
            inside = self.in_name is not None
            self.collector.symbol(body, address, kind=self.in_kind if inside else self.out_kind, size=size or None,
                                  section=self.in_name if inside else self.out_name, origin=self.in_origin,
                                  line=number)

    def assignment(self, name: str, body: str, address: int, section: Optional[str], number: int) -> None:
        """A label for ``name`` where its value is known (``= .`` or a plain number), else a counted constant."""
        value = assigned_value(body, address)
        if value is None:
            self.collector.constant()
        else:
            self.collector.symbol(name, value, kind=LABEL, section=section, line=number)

    def top(self, body: str, address: int, size: int, number: int) -> None:
        name = assignment_name(body)
        if name is not None or body.startswith(".") and body[1:].lstrip().startswith("="):
            if name is not None:
                self.assignment(name, body, address, None, number)
            return
        self.out_name = self.collector.clean(body, MAX_SECTION_NAME)
        self.out_kind = _kind(self.out_name)
        self.out_skip = non_allocated(body)
        self.in_name = None
        self.in_origin = ""
        if not self.out_skip:
            self.collector.section(self.out_name, start=address, size=size, line=number)

    def inner(self, body: str, address: int, number: int) -> None:
        if body.startswith(_BYTE_COMMANDS):
            return
        name = assignment_name(body)
        if name is not None or body.startswith(".") and body[1:].lstrip().startswith("="):
            if name is not None and not self.out_skip:
                self.assignment(name, body, address, self.out_name, number)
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
        # Shared by every symbol below: cleaned once here, not once per symbol.  An empty "file:()" leaves the
        # symbols in the output section.
        self.in_name = self.collector.clean(section, MAX_SECTION_NAME) if section else None
        self.in_kind = _kind(self.in_name)
        self.in_origin = self.collector.clean(origin, MAX_ORIGIN)


def parse(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector) -> None:
    reader = _Reader(collector)
    for number, raw in lines:
        text = collector.line(number, raw)
        if text is not None:
            reader.line(number, text)
