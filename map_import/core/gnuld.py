"""GNU ld ``-Map`` files.

Only the ``Linker script and memory map`` part is read; ``Archive member
included``, ``Allocating common symbols``, ``Discarded input sections`` and
``Memory Configuration`` are skipped and ``Cross Reference Table`` ends the
scan.  Inside the memory map::

    .text           0x0000000000001040      0x1a5            (output section, column 0)
     .text.main     0x0000000000001040       0x2a main.o     (input section, one space)
                    0x0000000000001040                main   (symbol)
                    0x00000000000011a0                PROVIDE (__etext = .)
     .text.a_very_long_section_name                          (a wrapped name ...)
                    0x0000000000001070       0x26 lib.o      (... and its fields)

Long names wrap onto the next line for output and input sections.  Symbols
take their kind from the input section's name (``.text*`` code, ``.data*``,
``.bss*``, ``.rodata*`` and ``COMMON`` data).  A symbol's size is known only
when it is the single symbol at the start of an input section of its own:
one named after it (``.text.main``, ``.text.startup.main``, ``.bss.counter``
from ``-ffunction-sections``/``-fdata-sections``; ``.text._ZN2ns1fEv`` for a
demangled C++ name) or a ``COMMON`` block.  A shared ``.data`` or ``.bss``
section of an object (a global followed by statics, which GNU ld does not
list) gives no size.  Assignments and
``PROVIDE`` become labels; ``[!provide]``, ``. = ...``, ``ASSERT``,
``*fill*``, input patterns ``*(...)``, ``KEEP``, ``LOAD``, ``OUTPUT(``,
``START GROUP``/``END GROUP``, ``/DISCARD/`` and non-allocated sections
(``.debug*``, ``.comment``, ``.stab*``, ``*.attributes``) are ignored.
"""

from __future__ import annotations

import re
from typing import Iterable, List, Optional, Tuple

from .model import (DATA, FUNCTION, LABEL, MAX_ORIGIN, MAX_SECTION_NAME, SECTION_CODE, SECTION_DATA, UNKNOWN,
                    Collector, kind_from_section, looks_demangled)
from .text import parse_hex

__all__ = ["TITLE", "assignment_name", "non_allocated", "own_section", "parse"]

TITLE = "GNU ld -Map"

_HEADINGS = (
    ("Archive member included", "ignore"),
    ("As-needed library included", "ignore"),
    ("Allocating common symbols", "ignore"),
    ("Discarded input sections", "ignore"),
    ("Memory Configuration", "ignore"),
    ("Linker script and memory map", "map"),
    ("Cross Reference Table", "end"),
)
_COLUMN0_KEYWORDS = frozenset({"LOAD", "START", "END", "OUTPUT", "TARGET", "INPUT", "GROUP", "SEARCH_DIR",
                               "INCLUDE", "ENTRY", "STARTUP", "OUTPUT_FORMAT", "OUTPUT_ARCH"})
_INPUT_KEYWORDS = frozenset({"KEEP", "SORT", "FILL", "ASSERT", "BYTE", "SHORT", "LONG", "QUAD", "SQUAD",
                             "CREATE_OBJECT_SYMBOLS", "INCLUDE", "CONSTRUCTORS", "SORT_BY_NAME",
                             "SORT_BY_ALIGNMENT", "LINKER_VERSION"})
_NON_ALLOCATED = (".debug", ".zdebug", ".comment", ".stab", ".gnu.attributes", ".gnu_debuglink", ".gnu.warning",
                  ".symtab", ".strtab", ".shstrtab", ".line", ".note.gnu.gold-version", ".gnu.build.attributes")
#: Column of the address on symbol and assignment lines (sizes and their notes sit further right).
SYMBOL_COLUMN = 16
_PROVIDE = re.compile(r"(?:PROVIDE_HIDDEN|PROVIDE|HIDDEN)\s*\(\s*([^\s=()]+)\s*=")
#: ``name = expr`` and compound forms; the linker prints spaces around the operator, which a demangled
#: ``operator=(...)`` never has.
_ASSIGN = re.compile(r"([^\s=()]+)\s+(?:[-+*/%&|^]|<<|>>)?=(?:\s|$)")


def non_allocated(name: str) -> bool:
    """Whether output section ``name`` holds no program data (debug info, comments, attributes, /DISCARD/)."""
    return name == "/DISCARD/" or name.startswith(_NON_ALLOCATED) or name.endswith(".attributes")


def assignment_name(text: str) -> Optional[str]:
    """The symbol a linker-script assignment defines (``x = .``, ``PROVIDE (x = .)``), or ``None``.

    ``None`` also for assignments to ``.`` (the location counter) and for
    text that is not an assignment.
    """
    match = _PROVIDE.match(text) or _ASSIGN.match(text)
    if match is None:
        return None
    name = match.group(1)
    return None if name == "." else name


def own_section(section: str, name: str) -> bool:
    """Whether input section ``section`` holds symbol ``name`` alone, so that its size is the symbol's size.

    True for ``COMMON`` blocks and for per-symbol sections named after the
    symbol (``.text.main``, ``.text.startup.main``, ``.data.rel.ro.table``);
    a demangled C++ name (``ns::f(int)``) matches a section named after a
    mangled one (``.text._ZN2ns1fEi``).
    """
    if section == "COMMON":
        return True
    if looks_demangled(name):
        return "._Z" in section
    return len(section) > len(name) + 1 and section.endswith("." + name)


def _symbol_kind(section: Optional[str]) -> str:
    kind = kind_from_section(section)
    if kind == SECTION_CODE:
        return FUNCTION
    if kind == SECTION_DATA:
        return DATA
    return UNKNOWN


class _Reader:
    """The memory map's state.

    The output and input section names and the input section's origin are
    shared by every symbol below them, so they are cleaned (and the symbol
    kind they give is worked out) once, when they are set, not once per
    symbol; ``in_raw`` keeps the input section's name as listed for
    :func:`own_section`.
    """

    def __init__(self, collector: Collector) -> None:
        self.collector = collector
        self.mode = "map"
        self.out_name: Optional[str] = None
        self.out_kind = UNKNOWN
        self.out_skip = False
        self.pending_out: Optional[str] = None
        self.pending_in: Optional[str] = None
        self.in_name: Optional[str] = None
        self.in_kind = UNKNOWN
        self.in_raw = ""
        self.in_addr = 0
        self.in_size: Optional[int] = None
        self.in_origin = ""
        self.buffer: List[Tuple[str, int, int]] = []
        self.multi = False

    # -- headings and structure
    def heading(self, body: str) -> bool:
        for prefix, mode in _HEADINGS:
            if body.startswith(prefix):
                self.flush()
                self.mode = mode
                self.out_name = None
                self.out_kind = UNKNOWN
                self.out_skip = False
                self.pending_out = self.pending_in = None
                return True
        return False

    def set_output(self, name: str) -> None:
        self.out_name = self.collector.clean(name, MAX_SECTION_NAME)
        self.out_kind = _symbol_kind(self.out_name)
        self.out_skip = non_allocated(name)

    def start_output(self, name: str, tokens: List[str], number: int) -> None:
        self.flush()
        self.in_name = None
        address = parse_hex(tokens[0]) if tokens else None
        size = parse_hex(tokens[1]) if len(tokens) > 1 else None
        self.set_output(name)
        if address is not None and not self.out_skip:
            self.collector.section(self.out_name, start=address, size=size, line=number)

    def start_input(self, name: str, tokens: List[str]) -> None:
        self.flush()
        address = parse_hex(tokens[0]) if tokens else None
        if address is None:
            self.in_name = None
            return
        self.in_name = self.collector.clean(name, MAX_SECTION_NAME)
        self.in_kind = _symbol_kind(self.in_name)
        self.in_raw = name
        self.in_addr = address
        self.in_size = parse_hex(tokens[1]) if len(tokens) > 1 else None
        self.in_origin = self.collector.clean(" ".join(tokens[2:]), MAX_ORIGIN)
        self.buffer = []
        self.multi = False

    # -- symbols
    def emit(self, name: str, address: int, number: int, size: Optional[int] = None) -> None:
        if self.in_name is not None:
            self.collector.symbol(name, address, kind=self.in_kind, size=size, section=self.in_name,
                                  origin=self.in_origin, line=number)
        else:
            self.collector.symbol(name, address, kind=self.out_kind, size=size, section=self.out_name, line=number)

    def add_symbol(self, name: str, address: int, number: int) -> None:
        if self.out_skip:
            return
        if self.in_name is None or self.multi:
            self.emit(name, address, number)
        elif not self.buffer:
            self.buffer.append((name, address, number))
        else:
            self.multi = True
            for item in self.buffer:
                self.emit(*item)
            self.buffer = []
            self.emit(name, address, number)

    def flush(self) -> None:
        """The input section ended: its single symbol at the section start gets the size of a section of its own."""
        if self.buffer:
            name, address, number = self.buffer[0]
            own = self.in_name is not None and own_section(self.in_raw, name)
            size = self.in_size if own and address == self.in_addr and self.in_size else None
            self.emit(name, address, number, size)
        self.buffer = []
        self.multi = False

    # -- lines
    def line(self, number: int, text: str) -> None:
        body = text.strip()
        if not body:
            return
        indent = len(text) - len(text.lstrip())
        if indent == 0 and self.heading(body):
            return
        if self.mode != "map":
            return
        if indent == 0:
            self.column0(body, number)
        elif indent == 1:
            self.column1(body)
        else:
            self.indented(body, number, indent)

    def end_input(self) -> None:
        self.flush()
        self.in_name = None

    def column0(self, body: str, number: int) -> None:
        tokens = body.split()
        first = tokens[0]
        self.pending_out = self.pending_in = None
        if first in _COLUMN0_KEYWORDS or "(" in first:
            self.end_input()
            return
        if len(tokens) == 1:
            self.end_input()
            self.pending_out = first
            return
        if tokens[1][:2] in ("0x", "0X") and parse_hex(tokens[1]) is not None:
            self.start_output(first, tokens[1:], number)

    def column1(self, body: str) -> None:
        tokens = body.split()
        first = tokens[0]
        self.pending_in = None
        if self.pending_out is not None:  # an output section without an address line (/DISCARD/ and the like)
            self.end_input()
            name, self.pending_out = self.pending_out, None
            self.set_output(name)
        if first.startswith("*") or "(" in first or first in _INPUT_KEYWORDS:
            return
        if len(tokens) == 1:
            self.end_input()
            self.pending_in = first
            return
        if tokens[1][:2] in ("0x", "0X"):
            self.start_input(first, tokens[1:])

    def indented(self, body: str, number: int, indent: int) -> None:
        tokens = body.split()
        if self.pending_out is not None:
            name, self.pending_out = self.pending_out, None
            self.start_output(name, tokens, number)
            return
        if self.pending_in is not None:
            name, self.pending_in = self.pending_in, None
            self.start_input(name, tokens)
            return
        if indent > SYMBOL_COLUMN + 8:
            return  # a note in the size column, such as "0x2c (size before relaxing)"
        first = tokens[0]
        if first[:2] not in ("0x", "0X"):
            return  # [!provide], a pattern or a byte command without an address
        address = parse_hex(first)
        rest = body[len(first):].strip()
        if address is None:
            self.collector.skip()
            return
        if not rest or rest.split(None, 1)[0][:2] in ("0x", "0X") or rest.startswith(("ASSERT", "*")):
            return  # byte commands, fill and asserts
        name = assignment_name(rest)
        if name is not None:
            if not self.out_skip:
                self.collector.symbol(name, address, kind=LABEL, section=self.out_name, line=number)
            return
        if rest.startswith(".") and (rest == "." or rest[1:].lstrip().startswith("=")):
            return
        self.add_symbol(rest, address, number)


def parse(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector) -> None:
    reader = _Reader(collector)
    for number, raw in lines:
        text = collector.line(number, raw)
        if text is None:
            continue
        reader.line(number, text)
        if reader.mode == "end":
            break
    reader.flush()
