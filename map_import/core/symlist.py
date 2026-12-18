"""Plain symbol lists, one symbol per line.

Shapes (one per file, chosen by a vote over the first 2000 entries; lines of
another shape are counted as skipped):

* ``ADDR NAME``: n64sym's default output and other address/name lists.
* ``ADDR LETTER NAME`` and ``ADDR SIZE LETTER NAME``: ``nm``, ``nm -S``,
  ``System.map`` and ``/proc/kallsyms`` (a trailing ``[module]`` is kept as
  the origin).  GNU ``nm -S`` prints no size for a symbol of size zero, so
  the ``nm -S`` shape also reads lines without the size column.
  ``T``/``t`` are functions; ``D d B b R r G g S s V v C c u`` data;
  ``W w i ?`` unknown; ``A a U N n - p`` are skipped (``A``/``a`` counted as
  constants).  Lowercase letters are local except ``u`` (unique global),
  ``i`` (an ELF ifunc, whatever its binding) and ``c`` (common, always
  global), which are global; ``W w V v`` are weak.
  In these shapes and ``ADDR NAME`` the name is the rest of the line, so
  demangled names with spaces (``nm -C``: ``ns::K::f(int) const``,
  ``vtable for K``, ``f(int) [clone .cold]``) are read whole; a name with
  spaces must look demangled.
* ``NAME ADDR [f|l]``: Ghidra's ImportSymbolsScript (``SPACE:`` and
  ``REGION:`` address prefixes are stripped; no flag means a label).
* ``ADDR,TYPE,NAME[,description]``: Project64 ``.sym`` files (``code``,
  ``data``, ``u8``/``s8`` to ``u64``/``s64``, ``float``, ``double``,
  ``v2``/``v3``/``v4``).
"""

from __future__ import annotations

import re
from functools import partial
from itertools import chain, compress, islice, repeat
from operator import and_, itemgetter, not_
from types import MappingProxyType
from typing import Callable, Iterable, Iterator, List, Optional, Tuple

from .model import DATA, FUNCTION, GLOBAL, LABEL, LOCAL, UNKNOWN, WEAK, Collector, split_signature
from .text import parse_hex

__all__ = ["SHAPES", "TITLE", "entry_mask", "match_shape", "parse", "vote"]

TITLE = "Symbol list"
SHAPES = ("csv", "nm-size", "nm", "address-name", "name-address")
#: Entries the shape vote looks at, and the characters it may buffer while voting.
VOTE_LINES = 2000
VOTE_CHARS = 1024 * 1024
#: Lines sorted into entry lines and padding at a time (a batch holds at most this many lines of at most
#: ``max_line_chars`` characters each).
BATCH = 128
_COMMENTS = ("#", "//", ";")
_NM_FUNCTION = "Tt"
_NM_DATA = "DdBbRrGgSsVvCcu"
_NM_UNKNOWN = "Wwi?"
_NM_SKIP = "UNn-p"
_NM_CONSTANT = "Aa"
_NM_LETTERS = _NM_FUNCTION + _NM_DATA + _NM_UNKNOWN + _NM_SKIP + _NM_CONSTANT
#: Lowercase letters that do not mean local: ``u`` (unique global), ``i`` (an ELF ifunc, whatever its binding) and
#: ``c`` (a small common symbol, always global); binutils picks them before it upper-cases global letters.
_NM_NOT_LOCAL = "uic"
#: Start of a `` [clone .constprop.0]`` suffix that ``nm -C`` prints after GCC clones of demangled functions.
_CLONE = " [clone "
#: A kallsyms ``[module]`` name (no whitespace; ``[clone .cold]`` is part of a demangled name instead).
_MODULE = re.compile(r"[A-Za-z0-9_.-]+")
_NUMBER = itemgetter(0)
_TEXT = itemgetter(1)
_P64_TYPES = MappingProxyType({
    "code": (FUNCTION, None, None), "data": (DATA, None, None),
    "u8": (DATA, "u8", 1), "s8": (DATA, "s8", 1), "u16": (DATA, "u16", 2), "s16": (DATA, "s16", 2),
    "u32": (DATA, "u32", 4), "s32": (DATA, "s32", 4), "u64": (DATA, "u64", 8), "s64": (DATA, "s64", 8),
    "float": (DATA, "f32", 4), "double": (DATA, "f64", 8), "v2": (DATA, "f32", 8), "v3": (DATA, "f32", 12),
    "v4": (DATA, "f32", 16),
})

#: One parsed entry: (name, address, kind, size, data type, binding, origin, skip reason or "").
Entry = Tuple[str, int, str, Optional[int], Optional[str], str, str, str]


#: A bare or ``0x`` hexadecimal address (an ``h`` suffix is not one in these lists).
_address = partial(parse_hex, suffix=False)


def _nm_letter(letter: str) -> Tuple[str, str, str]:
    """``(kind, binding, skip reason or "")`` of an ``nm`` type letter."""
    if letter in _NM_CONSTANT:
        return UNKNOWN, GLOBAL, "constant"
    if letter in _NM_SKIP:
        return UNKNOWN, GLOBAL, "skip"
    if letter in _NM_FUNCTION:
        kind = FUNCTION
    elif letter in _NM_DATA:
        kind = DATA
    else:
        kind = UNKNOWN
    if letter in "WwVv":
        binding = WEAK
    elif letter.islower() and letter not in _NM_NOT_LOCAL:
        binding = LOCAL
    else:
        binding = GLOBAL
    return kind, binding, ""


_NM_TABLE = MappingProxyType({letter: _nm_letter(letter) for letter in _NM_LETTERS})


def _nm_entry(address: int, size: Optional[int], letter: str, name: str, origin: str) -> Entry:
    kind, binding, reason = _NM_TABLE[letter]
    return name, address, kind, size, None, binding, origin, reason


#: Phrases ``nm -C`` (c++filt) puts in front of special symbols' names.
_DEMANGLED_PREFIXES = ("vtable for ", "VTT for ", "construction vtable for ", "typeinfo for ", "typeinfo name for ",
                       "guard variable for ", "non-virtual thunk to ", "virtual thunk to ",
                       "covariant return thunk to ", "reference temporary ", "TLS init function for ",
                       "TLS wrapper function for ", "transaction clone for ", "reference for ")


def _demangled_with_spaces(name: str) -> bool:
    """Whether a name with spaces is demangled C++: it has ``::``, ends in an argument list (and qualifiers), or
    starts with an ``nm -C`` phrase such as ``vtable for``; GCC clone suffixes (``f(int) [clone .cold]``) are
    looked past."""
    name = _without_clone_suffixes(name)
    return "::" in name or name.startswith(_DEMANGLED_PREFIXES) or split_signature(name)[0] != name


def _without_clone_suffixes(name: str) -> str:
    """``name`` without its trailing `` [clone .xxx]`` suffixes (any number; one backward scan, linear time)."""
    end = len(name)
    while end and name[end - 1] == "]":
        start = name.rfind(_CLONE, 0, end)
        if start < 0 or name.find("]", start, end - 1) >= 0 or end - 1 == start + len(_CLONE):
            break
        end = start
    return name[:end]


def _name_and_module(rest: str) -> Optional[Tuple[str, str]]:
    """The name and the kallsyms ``[module]`` (or "") in what follows the fixed fields, or ``None``.

    A trailing ``[...]`` is a module only when it holds one module-like word
    (``[ext4]``); ``[clone .constprop.0]`` stays part of a demangled name.  A
    name with spaces is accepted only when it looks like demangled C++
    (:func:`_demangled_with_spaces`), so that prose is not read as a list.
    """
    name = rest.strip()
    module = ""
    if name.endswith("]"):
        head, _sep, last = name.rpartition("[")
        if head and head[-1:].isspace() and _MODULE.fullmatch(last, 0, len(last) - 1):
            name, module = head.rstrip(), last[:-1]
    if not name:
        return None
    if (" " in name or "\t" in name) and not _demangled_with_spaces(name):
        return None
    return name, module


def _csv(text: str) -> Optional[Entry]:
    parts = text.split(",", 3)
    if len(parts) < 3:
        return None
    address = _address(parts[0].strip())
    spec = _P64_TYPES.get(parts[1].strip().lower())
    name = parts[2].strip()
    if address is None or spec is None or not name or " " in name:
        return None
    kind, data_type, size = spec
    return name, address, kind, size, data_type, GLOBAL, "", ""


def _nm_size(text: str) -> Optional[Entry]:
    """An ``nm -S`` line: ``ADDR SIZE LETTER NAME``, or ``ADDR LETTER NAME`` (GNU ``nm -S`` prints no size column
    for a symbol of size zero, so both forms mix in one list)."""
    tokens = text.split(None, 3)
    if len(tokens) != 4 or len(tokens[2]) != 1 or tokens[2] not in _NM_LETTERS:
        return _nm(text)
    address = _address(tokens[0])
    size = _address(tokens[1])
    named = _name_and_module(tokens[3])
    if address is None or size is None or named is None:
        return _nm(text)
    return _nm_entry(address, size or None, tokens[2], named[0], named[1])


def _nm(text: str) -> Optional[Entry]:
    tokens = text.split(None, 2)
    if len(tokens) != 3 or len(tokens[1]) != 1 or tokens[1] not in _NM_LETTERS:
        return None
    address = _address(tokens[0])
    named = _name_and_module(tokens[2])
    if address is None or named is None:
        return None
    return _nm_entry(address, None, tokens[1], named[0], named[1])


def _address_name(text: str) -> Optional[Entry]:
    tokens = text.split(None, 1)
    if len(tokens) != 2:
        return None
    address = _address(tokens[0])
    named = _name_and_module(tokens[1])
    if address is None or named is None or named[1]:
        return None
    return named[0], address, UNKNOWN, None, None, GLOBAL, "", ""


def _name_address(text: str) -> Optional[Entry]:
    tokens = text.split()
    if len(tokens) not in (2, 3) or (len(tokens) == 3 and tokens[2].lower() not in ("f", "l")):
        return None
    address = _address(tokens[1].rsplit(":", 1)[-1])
    if address is None:
        return None
    kind = FUNCTION if len(tokens) == 3 and tokens[2].lower() == "f" else LABEL
    return tokens[0], address, kind, None, None, GLOBAL, "", ""


#: The reader of each shape (in the order of :data:`SHAPES`).
_READERS = MappingProxyType({
    "csv": _csv, "nm-size": _nm_size, "nm": _nm, "address-name": _address_name, "name-address": _name_address,
})


def match_shape(shape: str, text: str) -> Optional[Entry]:
    """``text`` read as ``shape``, or ``None`` when it does not fit."""
    try:
        reader = _READERS[shape]
    except KeyError:
        raise ValueError(f"unknown shape {shape!r}") from None
    return reader(text)


def _entry_text(text: str) -> Optional[str]:
    body = text.strip()
    if not body or body.startswith(_COMMENTS):
        return None
    return body


def entry_mask(bodies: Iterable[str]) -> Iterator[bool]:
    """For stripped lines, whether each is an entry line (neither blank nor a comment); evaluated in C."""
    bodies = tuple(bodies)
    return map(and_, map(bool, bodies), map(not_, map(str.startswith, bodies, repeat(_COMMENTS))))


def vote(texts: Iterable[str]) -> Optional[str]:
    """The shape most entry lines of ``texts`` fit (ties: the order of :data:`SHAPES`), or ``None``.

    Every ``nm`` line also reads as ``nm-size`` (whose size column may be
    missing), so ``nm-size`` stands only when some line has the size column.
    """
    counts = dict.fromkeys(SHAPES, 0)
    readers = tuple(_READERS.items())
    seen = 0
    for text in texts:
        body = _entry_text(text)
        if body is None:
            continue
        seen += 1
        for shape, reader in readers:
            if reader(body) is not None:
                counts[shape] += 1
        if seen >= VOTE_LINES:
            break
    if counts["nm-size"] == counts["nm"]:
        counts["nm-size"] = 0  # no line has a size column: a plain nm list
    best = max(SHAPES, key=lambda shape: (counts[shape], -SHAPES.index(shape)))
    return best if counts[best] else None


def _entry_lines(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector) -> Iterator[Tuple[int, str]]:
    """The entry lines of ``lines`` (neither blank, a comment nor over-long); every line is counted on ``collector``.

    Lines are sorted :data:`BATCH` at a time by C-level ``map`` and
    ``compress`` calls, so padding (millions of blank or comment lines) costs
    no Python work per line and is never held beyond one batch.
    """
    return chain.from_iterable(_entry_batches(iter(lines), collector))


def _entry_batches(iterator: Iterator[Tuple[int, Optional[str]]],
                   collector: Collector) -> Iterator[Iterable[Tuple[int, str]]]:
    """The entry lines of each batch of :data:`BATCH` lines (lazily, as ``compress`` iterators)."""
    while True:
        batch = list(islice(iterator, BATCH))
        if not batch:
            return
        texts = list(map(_TEXT, batch))
        long_lines = texts.count(None)
        collector.lines_read(max(map(_NUMBER, batch)), long_lines)
        if long_lines:
            batch = list(compress(batch, texts))  # drops the over-long lines (None) and blank ones ("")
            texts = list(map(_TEXT, batch))
        yield compress(batch, entry_mask(map(str.strip, texts)))


def parse(lines: Iterable[Tuple[int, Optional[str]]], collector: Collector) -> None:
    """Vote on the shape over the first entry lines, then read every line in that shape.

    Only entry lines are held back for the vote (at most :data:`VOTE_LINES`
    of them and :data:`VOTE_CHARS` characters); blank, comment and over-long
    lines are counted as they arrive, so padding cannot grow the buffer.
    """
    entries = _entry_lines(lines, collector)
    buffered: List[Tuple[int, str]] = []
    chars = 0
    for number, raw in entries:
        buffered.append((number, raw))
        chars += len(raw)
        if len(buffered) >= VOTE_LINES or chars >= VOTE_CHARS:
            break
    shape = vote(raw for _number, raw in buffered)
    _read(chain(buffered, entries), _READERS[shape] if shape is not None else _no_shape, collector)


def _no_shape(_text: str) -> None:
    """The reader when no shape won the vote: no line fits."""
    return None


def _read(entries: Iterable[Tuple[int, str]], reader: Callable[[str], Optional[Entry]], collector: Collector) -> None:
    """Every entry line read by ``reader`` (kept short: it runs once per symbol)."""
    for number, raw in entries:
        entry = reader(raw.strip())
        if entry is None:
            collector.skip()
            continue
        name, address, kind, size, data_type, binding, origin, reason = entry
        if reason == "constant":
            collector.constant()
        elif reason:
            collector.skip()
        else:
            collector.symbol(name, address, kind=kind, size=size, data_type=data_type, binding=binding, origin=origin,
                             line=number)
