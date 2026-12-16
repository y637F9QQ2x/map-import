"""Arm Compiler armlink (Keil MDK) map files: the ``Image Symbol Table``.

Layout::

    Image Symbol Table

        Local Symbols

        Symbol Name                              Value     Ov Type        Size  Object(Section)

        static_helper                            0x08000201   Thumb Code    20  main.o(.text.static_helper)
        local_buf                                0x20000010   Data          32  main.o(.bss.local_buf)

        Global Symbols

        Symbol Name                              Value     Ov Type        Size  Object(Section)

        __Vectors_Size                           0x0000010c   Number         0  startup.o ABSOLUTE
        main                                     0x08000201   Thumb Code    48  main.o(.text.main)

``Thumb Code`` values carry the Thumb bit: the function starts at the even
address.  ``Number`` (constants) and ``Section`` entries are counted and
skipped.  ``Execution Region`` lines of the memory map become sections.
"""

from __future__ import annotations

import re
from typing import Iterable, Optional, Tuple

from .model import DATA, FUNCTION, GLOBAL, LOCAL, Collector
from .text import parse_dec, parse_hex

__all__ = ["TITLE", "parse"]

TITLE = "Arm armlink symbol table"
_ROW = re.compile(r"(?P<name>\S+)\s+(?P<value>0x[0-9A-Fa-f]{1,40})\s+(?:(?P<ov>\S+)\s+)?"
                  r"(?P<type>ARM Code|Thumb Code|Data|Number|Section)\s+(?P<size>[0-9]{1,40})(?:\s+(?P<obj>.+))?$")
_REGION = re.compile(r"Execution Region\s+(?P<name>\S+)\s+\((?P<fields>[^()]*)")


def _region(collector: Collector, text: str, number: int) -> None:
    match = _REGION.search(text)
    if match is None:
        return
    base: Optional[int] = None
    size: Optional[int] = None
    for field in match.group("fields").split(","):
        key, _sep, value = field.partition(":")
        key = key.strip().lower()
        if key in ("base", "exec base"):
            base = parse_hex(value.strip())
        elif key == "size":
            size = parse_hex(value.strip())
    if base is not None:
        collector.section(match.group("name"), start=base, size=size, line=number)


def _origin(obj: str) -> Tuple[str, Optional[str]]:
    """``main.o(.text.main)`` as ``("main.o", ".text.main")``."""
    if obj.endswith(")") and "(" in obj:
        head, _sep, section = obj[:-1].partition("(")
        return head.strip(), section.strip() or None
    return obj, None


def parse(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector) -> None:
    collector.arm_target = True
    in_table = False
    binding = GLOBAL
    for number, raw in lines:
        text = collector.line(number, raw)
        if text is None:
            continue
        body = text.strip()
        if not body:
            continue
        if body.startswith("Image Symbol Table"):
            in_table = True
            continue
        if "Execution Region" in body:
            _region(collector, body, number)
            continue
        if body.startswith(("Memory Map of the image", "Image component sizes")):
            in_table = False
            continue
        if body.startswith("===="):
            continue
        if body == "Local Symbols":
            binding = LOCAL
            continue
        if body == "Global Symbols":
            binding = GLOBAL
            continue
        if not in_table:
            continue
        match = _ROW.match(body)
        if match is None:
            if not body.startswith("Symbol Name"):
                collector.skip()
            continue
        value = parse_hex(match.group("value"))
        size = parse_dec(match.group("size"))
        kind_text = match.group("type")
        origin, section = _origin(match.group("obj") or "")
        if value is None:
            collector.skip()
            continue
        if kind_text == "Number":
            collector.constant()
            continue
        if kind_text == "Section":
            collector.skip()
            continue
        if kind_text == "Thumb Code":
            collector.symbol(match.group("name"), value & ~1, kind=FUNCTION, size=size or None, section=section,
                             thumb=True, binding=binding, origin=origin, line=number)
        elif kind_text == "ARM Code":
            collector.symbol(match.group("name"), value, kind=FUNCTION, size=size or None, section=section,
                             binding=binding, origin=origin, line=number)
        else:
            collector.symbol(match.group("name"), value, kind=DATA, size=size or None, section=section,
                             binding=binding, origin=origin, line=number)
