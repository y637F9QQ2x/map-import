"""Symbol files of matching-decompilation tool chains: splat ``symbol_addrs.txt`` and decomp-toolkit ``symbols.txt``.

Both share one line grammar::

    name = [section:]address; // key:value key:value flag

``//`` and ``#`` start comment lines.  splat (``osSendMesg = 0x80001234; //
type:func size:0x40 rom:0x1234``): ``type:func`` is a function; ``jtbl``,
``jtbl_label``, ``label`` and ``alabel`` are labels; ``s8`` to ``u64``,
``f32``, ``f64``, ``char``, ``asciz`` and capitalized custom types are data;
``rom:`` or ``segment:`` keys tell overlays apart; ``ignore:true`` entries
are skipped and ``absolute:true`` entries become labels.  decomp-toolkit
(``__start = .init:0x80003100; // type:function size:0x14C scope:global``):
``type`` is ``function``, ``object``, ``label`` or ``section``, ``scope`` is
``global``, ``local`` or ``weak``, ``data:`` names the element type and
the ``ABS`` section holds constants.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Dict, Iterable, List, Optional, Tuple

from .model import DATA, FUNCTION, GLOBAL, LABEL, LOCAL, UNKNOWN, WEAK, Collector
from .text import parse_int

__all__ = ["LINE", "SPLAT_TITLE", "DTK_TITLE", "attributes", "parse_dtk", "parse_splat", "split_line"]

SPLAT_TITLE = "splat symbol_addrs.txt"
DTK_TITLE = "decomp-toolkit symbols.txt"
LINE = re.compile(r"(?P<name>[^\s=;]+)\s*=\s*(?:(?P<section>[^\s:;=]+):)?(?P<addr>0[xX][0-9A-Fa-f]{1,40}|[0-9]{1,40})"
                  r"\s*;\s*(?://(?P<attrs>.*))?$")
_SPLAT_LABELS = frozenset({"jtbl", "jtbl_label", "label", "alabel", "ehtbl", "ehtbl_label"})
_SPLAT_TYPES = MappingProxyType({
    "s8": "s8", "u8": "u8", "s16": "s16", "u16": "u16", "s32": "s32", "u32": "u32", "s64": "s64", "u64": "u64",
    "f32": "f32", "f64": "f64", "float": "f32", "double": "f64", "char": "char", "asciz": "string",
    "char*": None, "void*": None, "ptr": None,
})
_DTK_DATA = MappingProxyType({
    "byte": "u8", "2byte": "u16", "4byte": "u32", "8byte": "u64", "float": "f32", "double": "f64",
    "string": "string", "wstring": "wstring", "sjis": "sjis",
})
_DTK_SCOPES = MappingProxyType({"global": GLOBAL, "local": LOCAL, "weak": WEAK})
#: Most attributes read from one line.
_MAX_ATTRS = 32


def attributes(text: Optional[str]) -> Tuple[Dict[str, str], List[str]]:
    """``key:value`` pairs and bare flags of a ``//`` comment (at most 32 entries)."""
    pairs: Dict[str, str] = {}
    flags: List[str] = []
    for token in (text or "").split()[:_MAX_ATTRS]:
        key, sep, value = token.partition(":")
        if sep and key:
            pairs.setdefault(key.lower(), value)
        else:
            flags.append(token.lower())
    return pairs, flags


def split_line(text: str) -> Optional["re.Match[str]"]:
    """The grammar match of one line, or ``None`` for comments, blank and malformed lines."""
    body = text.strip()
    if not body or body.startswith(("//", "#")):
        return None
    return LINE.match(body)


def _entries(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector):
    for number, raw in lines:
        text = collector.line(number, raw)
        if text is None:
            continue
        body = text.strip()
        if not body or body.startswith(("//", "#")):
            continue
        match = LINE.match(body)
        if match is None:
            collector.skip()
            continue
        address = parse_int(match.group("addr"))
        if address is None:
            collector.skip()
            continue
        pairs, flags = attributes(match.group("attrs"))
        yield number, match, address, pairs, flags


def parse_splat(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector) -> None:
    for number, match, address, pairs, flags in _entries(lines, collector):
        if pairs.get("ignore", "").lower() == "true" or "ignore" in flags:
            collector.skip()
            continue
        type_name = pairs.get("type")
        data_type: Optional[str] = None
        if pairs.get("absolute", "").lower() == "true":
            kind = LABEL
        elif type_name is None:
            kind = UNKNOWN
        elif type_name == "func":
            kind = FUNCTION
        elif type_name in _SPLAT_LABELS:
            kind = LABEL
        elif type_name in _SPLAT_TYPES:
            kind = DATA
            data_type = _SPLAT_TYPES[type_name]
        elif type_name[:1].isupper():
            kind = DATA
            data_type = type_name
        else:
            kind = UNKNOWN
        size = parse_int(pairs["size"]) if pairs.get("size") else None
        if "segment" in pairs:
            overlay: Optional[str] = "segment:" + pairs["segment"]
        elif "rom" in pairs:
            overlay = "rom:" + pairs["rom"]
        else:
            overlay = None
        collector.symbol(match.group("name"), address, kind=kind, size=size, section=match.group("section"),
                         data_type=data_type, overlay=overlay, line=number)


def parse_dtk(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector) -> None:
    for number, match, address, pairs, _flags in _entries(lines, collector):
        section = match.group("section")
        if section == "ABS":
            collector.constant()
            continue
        type_name = pairs.get("type")
        if type_name == "section":
            collector.skip()
            continue
        kind = {"function": FUNCTION, "object": DATA, "label": LABEL}.get(type_name or "", UNKNOWN)
        size = parse_int(pairs["size"]) if pairs.get("size") else None
        binding = _DTK_SCOPES.get(pairs.get("scope", "global"), GLOBAL)
        data_type = _DTK_DATA.get(pairs.get("data", ""))
        collector.symbol(match.group("name"), address, kind=kind, size=size, section=section, data_type=data_type,
                         binding=binding, line=number)
