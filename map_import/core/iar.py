"""IAR ILINK map files: the ``*** ENTRY LIST``.

Layout::

    # IAR ELF Linker V8.50.4.261/W32 for ARM
    ...
    *** ENTRY LIST
    ***

    Entry                       Address   Size  Type      Object
    -----                       -------   ----  ----      ------
    .iar.init_table$$Base          0x174          --   Gb  - Linker created -
    SystemCoreClock         0x2000'0000    0x4  Data  Gb  system.o [1]
    main                           0x1d1   0x20  Code  Gb  main.o [1]
    a_name_too_long_for_its_column
                                   0x2f1   0x10  Code  Lc  util.o [1]

Addresses may use ``'`` digit separators.  A long name stands on its own
line and takes its fields from the next one.  On Arm targets (banner ``for
ARM``) an odd ``Code`` address is a Thumb function at the even address;
other targets (STM8, RISC-V, ...) keep odd addresses.  ``--`` entries
(linker created) become labels, ``Lc`` entries are local and ``Wk`` entries
(weak definitions, such as the default interrupt handlers of a startup file)
are weak.  The table ends at the next ``***`` banner.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Iterable, Optional, Tuple

from .model import DATA, FUNCTION, GLOBAL, LABEL, LOCAL, WEAK, Collector
from .text import parse_dec, parse_hex

__all__ = ["TITLE", "parse"]

TITLE = "IAR ILINK map"
_FIELDS = (r"(?P<addr>0x[0-9A-Fa-f']{1,40})\s+(?:(?P<size>0x[0-9A-Fa-f']{1,40}|[0-9]{1,20})\s+)?"
           r"(?P<type>Code|Data|--)\s+(?P<scope>Gb|Lc|Wk)(?:\s+(?P<obj>.+))?$")
_SCOPES = MappingProxyType({"Gb": GLOBAL, "Lc": LOCAL, "Wk": WEAK})
_ROW = re.compile(r"(?P<name>\S+)\s+" + _FIELDS)
_CONTINUATION = re.compile(_FIELDS)
_LEGEND = re.compile(r"\[[0-9]{1,6}\] = ")


def _number(token: Optional[str]) -> Optional[int]:
    if not token:
        return None
    token = token.replace("'", "")
    return parse_hex(token) if token[:2] in ("0x", "0X") else parse_dec(token)


def parse(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector) -> None:
    in_table = False
    pending: Optional[str] = None
    for number, raw in lines:
        text = collector.line(number, raw)
        if text is None:
            continue
        body = text.strip()
        if not body:
            continue
        if "IAR ELF Linker" in body and " for ARM" in body:
            collector.arm_target = True
        if body.startswith("*** ENTRY LIST"):
            in_table = True
            pending = None
            continue
        if body.startswith("****") or (in_table and (body.startswith("*** ") or _LEGEND.match(body))):
            in_table = False  # the next banner, or the object legend ("[1] = ...") after the entries
            pending = None
            continue
        if not in_table or body == "***" or body.startswith("-----") or body.split()[:2] == ["Entry", "Address"]:
            continue
        match = _CONTINUATION.match(body) if pending is not None else None
        name = pending
        if match is None:
            match = _ROW.match(body)
            name = match.group("name") if match is not None else None
        if match is None or name is None:
            if len(body.split()) == 1:
                pending = body
            else:
                pending = None
                collector.skip()
            continue
        pending = None
        _entry(collector, name, match, number)


def _entry(collector: Collector, name: str, match: "re.Match[str]", number: int) -> None:
    address = _number(match.group("addr"))
    if address is None:
        collector.skip()
        return
    size = _number(match.group("size"))
    binding = _SCOPES[match.group("scope")]
    origin = (match.group("obj") or "").strip()
    kind_text = match.group("type")
    if kind_text == "--":
        collector.symbol(name, address, kind=LABEL, binding=binding, origin=origin, line=number)
    elif kind_text == "Code":
        thumb = collector.arm_target and address & 1 == 1
        collector.symbol(name, address & ~1 if thumb else address, kind=FUNCTION, size=size or None, thumb=thumb,
                         binding=binding, origin=origin, line=number)
    else:
        collector.symbol(name, address, kind=DATA, size=size or None, binding=binding, origin=origin, line=number)
