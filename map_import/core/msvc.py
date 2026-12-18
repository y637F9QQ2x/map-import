"""Microsoft LINK ``/MAP`` files (and maps in the same layout without the ``Rva+Base`` column).

Layout::

     module

     Timestamp is 5f1a2b3c (Thu Jul 23 12:34:56 2020)

     Preferred load address is 0000000140000000

     Start         Length     Name                   Class
     0001:00000000 0000d420H .text$mn                CODE
     0002:00000000 00000148H .idata$5                DATA

      Address         Publics by Value              Rva+Base               Lib:Object

     0000:00000000       __guard_flags              0000000000000000     <absolute>
     0001:00000000       main                       0000000140001000 f   main.obj
     0002:00000000       __imp_GetProcAddress       0000000140010000     kernel32:KERNEL32.dll

     entry point at        0001:00001234

     Static symbols

     0001:00000080       helper                     0000000140001080 f   main.obj

The contribution table (``Start Length Name Class``) becomes the sections
(the name before ``$``); publics and static symbols become symbols.  The
``f`` flag marks functions; other publics are data when their contribution's
class is ``DATA``, labels in ``CODE`` when the map has the flag column, and
of unknown kind otherwise (the classes are looked up once the whole file is
read, so each segment's contributions are sorted once).  ``<absolute>``
entries and segment ``0000`` entries without an ``Rva+Base`` address are
link-time constants (counted, not imported); other segment ``0000`` entries
(symbols outside every section, as this suite's Symbol Exporter writes them)
are imported at their ``Rva+Base`` address; ``<linker-defined>`` entries such
as ``__ImageBase`` become labels.  The reading follows the parser of this
suite's Symbol Exporter, extended.
"""

from __future__ import annotations

import bisect
from array import array
from typing import Dict, Iterable, List, Optional, Tuple

from .model import ADDRESS_LIMIT, DATA, FUNCTION, GLOBAL, LABEL, LOCAL, UNKNOWN, Collector, MapSection
from .text import parse_hex

__all__ = ["TITLE", "parse"]

TITLE = "Microsoft LINK /MAP"
_HEX = "0123456789abcdefABCDEF"


def _bare_hex(token: str, low: int, high: int) -> Optional[int]:
    """``token`` as bare hexadecimal of ``low`` to ``high`` digits, or ``None``."""
    if not low <= len(token) <= high or token.strip(_HEX):
        return None
    return parse_hex(token)


def _location(word: str) -> Optional[Tuple[int, int]]:
    """``SSSS:OOOOOOOO`` as ``(segment, offset)``, or ``None``."""
    segment, sep, offset = word.partition(":")
    if not sep:
        return None
    number = _bare_hex(segment, 4, 4)
    value = _bare_hex(offset, 1, 16)
    if number is None or value is None:
        return None
    return number, value


class _Contributions:
    """The contribution table per segment, for finding the class at ``segment:offset``.

    Rows are collected while the file is read and sorted once per segment by
    :meth:`freeze`; :meth:`klass` only bisects.
    """

    def __init__(self) -> None:
        self.rows: Dict[int, List[Tuple[int, int, str]]] = {}
        self._index: Dict[int, Tuple[List[int], List[Tuple[int, int, str]]]] = {}

    def add(self, segment: int, offset: int, length: int, klass: str) -> None:
        self.rows.setdefault(segment, []).append((offset, length, klass))

    def freeze(self) -> None:
        """Sort every segment's rows once (call after the last :meth:`add`)."""
        for segment, rows in self.rows.items():
            rows.sort()
            self._index[segment] = ([row[0] for row in rows], rows)
        self.rows = {}

    def klass(self, segment: int, offset: int) -> Optional[str]:
        index = self._index.get(segment)
        if index is None:
            return None
        starts, rows = index
        position = bisect.bisect_right(starts, offset) - 1
        if position < 0:
            return None
        start, length, klass = rows[position]
        return klass if offset < start + max(length, 1) else None


def parse(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector) -> None:
    contributions = _Contributions()
    segment_base: Dict[int, int] = {}
    pending = array("Q")  # indices of symbols whose kind depends on their contribution's class
    state = "header"
    for number, raw in lines:
        text = collector.line(number, raw)
        if text is None:
            continue
        words = text.split()
        if not words:
            continue
        location = _location(words[0])
        if location is not None:
            if state == "sections":
                _contribution(collector, contributions, location, words, number)
            elif state in ("publics", "statics"):
                _public(collector, pending, segment_base, location, words, state == "statics", number)
            continue
        lowered = [word.lower() for word in words[:6]]
        if "publics" in lowered and "value" in lowered:
            state = "publics"
        elif lowered[:2] == ["static", "symbols"]:
            state = "statics"
        elif lowered[:4] == ["start", "length", "name", "class"]:
            state = "sections"
        elif lowered[:4] == ["preferred", "load", "address", "is"]:
            if len(words) >= 5:
                base = _bare_hex(words[4], 1, 16)
                if base is not None:
                    collector.preferred_base = base
        elif lowered[:1] in (["exports"], ["fixups:"]) or lowered[:2] == ["line", "numbers"]:
            state = "other"
    contributions.freeze()
    _settle_kinds(collector, contributions, pending)
    _locate_sections(collector, segment_base)


def _settle_kinds(collector: Collector, contributions: _Contributions, pending: "array[int]") -> None:
    """Give every public without the ``f`` flag its kind from the class of the contribution that holds it."""
    for index in pending:
        collector.poll()
        symbol = collector.symbol_at(index)
        if symbol.location is None:
            continue
        klass = contributions.klass(*symbol.location)
        if klass == "DATA":
            collector.amend(index, kind=DATA)
        elif klass == "CODE" and symbol.address is not None:
            collector.amend(index, kind=LABEL)


def _contribution(collector: Collector, contributions: _Contributions, location: Tuple[int, int],
                  words: List[str], number: int) -> None:
    if len(words) < 3 or not words[1][-1:] in ("H", "h"):
        collector.skip()
        return
    length = _bare_hex(words[1][:-1], 1, 16)
    if length is None:
        collector.skip()
        return
    name = words[2]
    klass = words[3].upper() if len(words) > 3 else ""
    contributions.add(location[0], location[1], length, klass)
    base = name.split("$", 1)[0] or name
    collector.section(base, number=location[0], offset=location[1], size=length, klass=klass or None, line=number)


def _public(collector: Collector, pending: "array[int]", segment_base: Dict[int, int],
            location: Tuple[int, int], words: List[str], static: bool, number: int) -> None:
    if len(words) < 2:
        collector.skip()
        return
    name = words[1]
    index = 2
    address: Optional[int] = None
    if len(words) > 2:
        address = _bare_hex(words[2], 8, 16)
        if address is not None:
            index = 3
    flags = set()
    while index < len(words) and words[index] in ("f", "i"):
        flags.add(words[index])
        index += 1
    origin = " ".join(words[index:])
    segment, offset = location
    binding = LOCAL if static else GLOBAL
    if origin.lower() == "<linker-defined>":
        collector.symbol(name, address, location=None if address is not None else location, kind=LABEL,
                         origin=origin, binding=binding, line=number)
        return
    if origin.lower() == "<absolute>" or (segment == 0 and address is None):
        collector.constant()
        return
    if segment == 0:  # outside every section, with its absolute address (as Symbol Exporter writes it)
        collector.symbol(name, address, kind=FUNCTION if "f" in flags else UNKNOWN, binding=binding, origin=origin,
                         line=number)
        return
    if address is not None and segment not in segment_base and address >= offset:
        segment_base[segment] = address - offset
    kind = FUNCTION if "f" in flags else UNKNOWN
    if collector.symbol(name, address, location=location, kind=kind, binding=binding, origin=origin, line=number) \
            and kind == UNKNOWN:
        pending.append(collector.symbol_count - 1)


def _locate_sections(collector: Collector, segment_base: Dict[int, int]) -> None:
    """Give each contribution its address once a public in the same segment showed where the segment starts."""
    if not segment_base:
        return
    updated: List[MapSection] = []
    for section in collector.sections:
        base = segment_base.get(section.number) if section.number is not None else None
        if base is not None and section.offset is not None and section.start is None:
            start = base + section.offset
            if 0 <= start < ADDRESS_LIMIT:  # as Collector.section keeps it: a start past 64 bits stays unknown
                section = MapSection(section.name, section.number, start, section.size, section.klass,
                                     section.offset)
        updated.append(section)
    collector.replace_sections(updated)
