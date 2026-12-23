"""The parsed form of a map: symbols, sections and statistics, and the collector that builds it under caps."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Callable, Dict, List, Optional, Tuple

from .errors import AnalysisCancelled, LimitError
from .text import Limits

__all__ = [
    "BINDINGS", "DATA", "DATA_TYPES", "FUNCTION", "GLOBAL", "KINDS", "LABEL", "LOCAL", "MAX_DEMANGLE_CHARS",
    "SECTION_CODE", "SECTION_DATA", "UNKNOWN", "WEAK", "Collector", "MapSection", "MapSymbol", "ParsedMap", "Stats",
    "clean_name", "demangle_candidate", "is_mapping_symbol", "kind_from_section", "looks_demangled", "looks_mangled",
    "split_signature",
]

FUNCTION = "function"
DATA = "data"
LABEL = "label"
UNKNOWN = "unknown"
KINDS = (FUNCTION, DATA, LABEL, UNKNOWN)

GLOBAL = "global"
WEAK = "weak"
LOCAL = "local"
BINDINGS = (GLOBAL, WEAK, LOCAL)

SECTION_CODE = "code"
SECTION_DATA = "data"

#: Element size of every data type a reader can report (strings: the size of one character).
DATA_TYPES = MappingProxyType({
    "u8": 1, "s8": 1, "u16": 2, "s16": 2, "u32": 4, "s32": 4, "u64": 8, "s64": 8, "f32": 4, "f64": 8,
    "char": 1, "string": 1, "sjis": 1, "wstring": 2,
})
#: Data types that describe one value of their element size (strings need a stated size).
SCALAR_TYPES = frozenset({"u8", "s8", "u16", "s16", "u32", "s32", "u64", "s64", "f32", "f64", "char"})
#: Longest object/module name and section name kept per symbol.
MAX_ORIGIN = 256
MAX_SECTION_NAME = 256
#: Longest overlay key kept (splat ``rom:``/``segment:`` values).
MAX_OVERLAY = 128
ADDRESS_LIMIT = 1 << 64

#: Name parts that make a section code wherever they appear.
_CODE_PARTS = frozenset({"text", "plt", "iplt", "ramfunc", "ramfuncs", "stub", "stubs"})
#: Name parts that make a section code only when no data part follows (``.init`` is code, ``.init.data`` is not).
_WEAK_CODE_PARTS = frozenset({"init", "fini"})
_DATA_PARTS = frozenset({
    "data", "data1", "bss", "rodata", "rodata1", "sdata", "sbss", "sdata2", "sbss2", "tdata", "tbss", "common",
    "const", "econst", "cinit", "noinit", "isr_vector", "rdata", "srodata", "got", "dynamic", "init_array",
    "fini_array", "preinit_array", "ctors", "dtors", "eh_frame", "eh_frame_hdr", "gcc_except_table", "exidx",
    "extab", "switch", "ebss", "sysmem", "stack", "heap", "idata", "pdata", "xdata", "tls", "pinit", "binit",
})
_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
#: The whitespace characters ``str.strip`` removes that belong to a dropped category.
_STRIPPED_DROPS = "\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f\x85\u2028\u2029"
_MANGLED_PREFIXES = ("?", "_Z", "__Z", "_R", "@", "$s")
_QUALIFIERS = frozenset({"const", "volatile", "&", "&&", "noexcept"})
#: Longest name handed to a demangler (real mangled names are shorter; native demanglers recurse per nesting level).
MAX_DEMANGLE_CHARS = 1024
#: Longest run of one repeated character a name may have to be handed to a demangler (``PPPP...``, ``$$$$...``).
MAX_DEMANGLE_RUN = 16
#: Characters that open or qualify a nesting level in the Itanium, Microsoft, Rust and Swift schemes.
_NESTING = frozenset("PRKOIEN$?@")
#: Most nesting characters a name handed to a demangler may contain.
MAX_DEMANGLE_NESTING = 256
#: Arm, AArch64 and RISC-V mapping symbols (``$a``, ``$t``, ``$d``, ``$x``, optionally with a ``.suffix``).
_MAPPING_SYMBOLS = frozenset({"$a", "$t", "$d", "$x"})


@dataclass(frozen=True, slots=True)
class MapSymbol:
    """One symbol as the map lists it.

    ``address`` is as listed (``None`` when only ``location``, a
    ``(segment, offset)`` pair, is known).  ``thumb`` marks an Arm Thumb
    function whose address has already been made even.
    """

    name: str
    address: Optional[int]
    location: Optional[Tuple[int, int]] = None
    kind: str = UNKNOWN
    size: Optional[int] = None
    section: Optional[str] = None
    thumb: bool = False
    data_type: Optional[str] = None
    binding: str = GLOBAL
    origin: str = ""
    overlay: Optional[str] = None
    line: int = 0


@dataclass(frozen=True, slots=True)
class MapSection:
    """A section or region the map lists.

    ``start`` is an address when known.  Numbered sections (Microsoft
    ``segment:offset`` contributions) carry ``number`` and ``offset`` (the
    offset inside that segment).
    """

    name: str
    number: Optional[int] = None
    start: Optional[int] = None
    size: Optional[int] = None
    klass: Optional[str] = None
    offset: Optional[int] = None


@dataclass(frozen=True, slots=True)
class Stats:
    lines: int = 0
    skipped: int = 0
    long_lines: int = 0
    constants: int = 0
    locals: int = 0
    truncated_names: int = 0
    #: Names whose spelling changed because control, format or line-separator characters were removed.
    cleaned_names: int = 0


@dataclass(frozen=True, slots=True)
class ParsedMap:
    dialect: str
    title: str
    symbols: Tuple[MapSymbol, ...]
    sections: Tuple[MapSection, ...]
    preferred_base: Optional[int]
    arm_target: bool
    stats: Stats
    warnings: Tuple[str, ...]
    warnings_dropped: int = 0


def clean_name(raw: str, max_chars: int) -> Tuple[str, bool]:
    """``raw`` without control, format and line-separator characters, trimmed, cut to ``max_chars``.

    Returns ``(name, truncated)``.  At most ``max_chars * 4 + 16`` characters
    are examined (dropped characters do not count toward ``max_chars``), so a
    long run of them costs bounded work; a name with characters left
    unexamined counts as truncated.
    """
    name, truncated, _removed = _clean_name_ex(raw, max_chars)
    return name, truncated


def _clean_name_ex(raw: str, max_chars: int) -> Tuple[str, bool, bool]:
    """:func:`clean_name` as ``(name, truncated, removed)``.

    ``removed`` is set when a control, format or line-separator character was
    dropped: by the trim at the start (or at the end of a name that is not
    cut), or inside the examined part before the cut (characters past the cut
    are not examined and do not count).
    """
    text = raw.strip()
    lead = len(raw) - len(raw.lstrip()) if len(text) != len(raw) else 0
    removed = lead > 0 and _has_stripped_drop(raw[:lead])
    trailing = len(text) + lead != len(raw) and _has_stripped_drop(raw[lead + len(text):])
    if len(text) <= max_chars and text.isprintable():
        return text, False, removed or trailing
    out: List[str] = []
    examined = max_chars * 4 + 16
    truncated = len(text) > examined
    for char in text[:examined]:
        if unicodedata.category(char) in _DROP_CATEGORIES:
            removed = True
            continue
        if len(out) >= max_chars:
            truncated = True
            break
        out.append(char)
    # trailing characters the trim removed lie past the cut of a truncated name
    return "".join(out).strip(), truncated, removed or (trailing and not truncated)


def _has_stripped_drop(ends: str) -> bool:
    """Whether ``ends`` (removed by ``str.strip``) holds a character of a dropped category."""
    return any(char in ends for char in _STRIPPED_DROPS)


def kind_from_section(name: Optional[str]) -> Optional[str]:
    """:data:`SECTION_CODE`, :data:`SECTION_DATA` or ``None`` for a section name (``.text*`` is code, ...).

    The first decisive dot-separated part wins (``.bss.text`` is data,
    ``.text.data`` is code).  ``init`` and ``fini`` only decide when no data
    part follows them, so ``.init`` and ``.init.text`` are code while
    ``.init.data`` and ``.init.rodata`` are data.
    """
    if not name:
        return None
    lowered = name[:MAX_SECTION_NAME].lower().replace("$", ".").replace(":", ".")
    weak_code = False
    for part in lowered.split("."):
        if part in _CODE_PARTS:
            return SECTION_CODE
        if part in _DATA_PARTS or part.startswith("noinit"):
            return SECTION_DATA
        if part in _WEAK_CODE_PARTS:
            weak_code = True
    return SECTION_CODE if weak_code else None


def looks_mangled(name: str) -> bool:
    """Whether ``name`` may be a mangled name worth handing to a demangler."""
    return name.startswith(_MANGLED_PREFIXES) or name.find("__", 1) > 0


def looks_demangled(name: str) -> bool:
    """Whether ``name`` is already demangled C++ (``ns::f(int)``, ``vtable for K``): it has ``::``, ``(`` or a space."""
    return "::" in name or "(" in name or " " in name


def demangle_candidate(name: str) -> bool:
    """Whether ``name`` may be handed to a native demangler.

    It must look mangled, have at most :data:`MAX_DEMANGLE_CHARS` characters,
    no run of more than :data:`MAX_DEMANGLE_RUN` identical characters and at
    most :data:`MAX_DEMANGLE_NESTING` nesting characters, so that a crafted,
    deeply nested name cannot exhaust a recursive demangler's native stack.
    """
    if len(name) > MAX_DEMANGLE_CHARS or not looks_mangled(name):
        return False
    run = 0
    previous = ""
    nesting = 0
    for char in name:
        run = run + 1 if char == previous else 1
        previous = char
        if run > MAX_DEMANGLE_RUN:
            return False
        if char in _NESTING:
            nesting += 1
    return nesting <= MAX_DEMANGLE_NESTING


def is_mapping_symbol(name: str) -> bool:
    """Whether ``name`` is an Arm/AArch64/RISC-V mapping symbol (``$a``, ``$t``, ``$d``, ``$x``, ``$d.1``)."""
    return name.split(".", 1)[0] in _MAPPING_SYMBOLS


def split_signature(name: str, max_chars: int = 4096) -> Tuple[str, str]:
    """``(short, full)`` for an already demangled name such as ``ns::K::f(int) const``.

    The short name drops the argument list (``ns::K::f``); names without one
    come back unchanged.  The scan is iterative and bounded by ``max_chars``.
    """
    if len(name) > max_chars or not name.endswith((")", "const", "volatile", "&", "noexcept")):
        return name, name
    close = name.rfind(")")
    if close < 0 or not set(name[close + 1:].split()) <= _QUALIFIERS:
        return name, name
    depth = 0
    opening = -1
    for index in range(close, -1, -1):
        char = name[index]
        if char == ")":
            depth += 1
        elif char == "(":
            depth -= 1
            if depth == 0:
                opening = index
                break
    if opening <= 0:
        return name, name
    short = name[:opening].rstrip()
    if not short or short.endswith(("operator", "::", "(")):
        return name, name
    return short, name


#: Units of work (symbols revisited after the parse, ...) between two cancellation polls of :meth:`Collector.poll`.
POLL_WORK = 4096
#: Cleaned section, origin and overlay names a :class:`Collector` remembers (see :meth:`Collector.shared_name`).
SHARED_NAMES = 64


class Collector:
    """Accumulates one parse under the caps of ``limits``, then :meth:`finish` freezes it.

    ``should_cancel`` is asked by :meth:`poll`, which readers call for work
    they do beyond reading lines (such as classifying symbols once the whole
    file is known).
    """

    def __init__(self, dialect: str, title: str, limits: Limits = Limits(),
                 should_cancel: Optional[Callable[[], bool]] = None) -> None:
        self.dialect = dialect
        self.title = title
        self.limits = limits
        self.should_cancel = should_cancel
        self.preferred_base: Optional[int] = None
        self.arm_target = False
        self.lines = 0
        self.skipped = 0
        self.long_lines = 0
        self.constants = 0
        self.locals = 0
        self.truncated_names = 0
        self.cleaned_names = 0
        self.warnings_dropped = 0
        self._work = 0
        self._symbols: List[MapSymbol] = []
        self._sections: List[MapSection] = []
        self._warnings: List[str] = []
        self._shared: Dict[Tuple[str, int], str] = {}

    @property
    def symbol_count(self) -> int:
        return len(self._symbols)

    def poll(self, work: int = 1) -> None:
        """Count ``work`` units and ask ``should_cancel`` every :data:`POLL_WORK` units."""
        self._work += work
        if self._work >= POLL_WORK:
            self._work = 0
            if self.should_cancel is not None and self.should_cancel():
                raise AnalysisCancelled("cancelled while reading the file")

    def line(self, number: int, text: Optional[str]) -> Optional[str]:
        """Bookkeeping for each line read: counts it, returns ``None`` for an over-long one.

        ``lines`` keeps the highest line number seen, so a reader may hand
        lines over out of order (the symbol list reader holds entry lines back
        while it votes on their layout).
        """
        if number > self.lines:
            self.lines = number
        if text is None:
            self.long_lines += 1
        return text

    def lines_read(self, highest: int, long_lines: int = 0) -> None:
        """Bookkeeping for a batch of lines counted at once: the highest line number and how many were over-long."""
        if highest > self.lines:
            self.lines = highest
        self.long_lines += long_lines

    def skip(self, count: int = 1) -> None:
        self.skipped += count

    def constant(self) -> None:
        self.constants += 1

    def warn(self, text: str) -> None:
        if len(self._warnings) < self.limits.max_warnings:
            self._warnings.append(clean_name(text, 512)[0])
        else:
            self.warnings_dropped += 1

    def clean(self, raw: str, limit: int) -> str:
        return clean_name(raw, limit)[0]

    def shared_name(self, raw: str, limit: int) -> str:
        """``raw`` cleaned and cut to ``limit`` characters like :func:`clean_name`, for a section, origin or overlay.

        Many symbols share such a name, so one that is not plain printable
        text (which takes the per-character scan) is cleaned once and
        remembered: the last :data:`SHARED_NAMES` of them, each at most
        ``limit * 4 + 16`` characters long (a longer one is cleaned each time,
        within the bounded scan of :func:`clean_name`).
        """
        text = raw.strip()
        if len(text) <= limit and text.isprintable():
            return text
        key = (raw, limit)
        cleaned = self._shared.get(key)
        if cleaned is None:
            cleaned = clean_name(raw, limit)[0]
            if len(raw) <= limit * 4 + 16:
                if len(self._shared) >= SHARED_NAMES:
                    self._shared.clear()
                self._shared[key] = cleaned
        return cleaned

    def symbol(self, raw_name: str, address: Optional[int], *, location: Optional[Tuple[int, int]] = None,
               kind: str = UNKNOWN, size: Optional[int] = None, section: Optional[str] = None,
               thumb: bool = False, data_type: Optional[str] = None, binding: str = GLOBAL, origin: str = "",
               overlay: Optional[str] = None, line: int = 0) -> bool:
        """Add a symbol; returns ``False`` (and counts a skipped line) when it is unusable.

        Kept short (the optional fields are settled by :func:`_map_symbol`):
        it runs once per symbol of the file.
        """
        if kind not in KINDS or binding not in BINDINGS:
            raise ValueError(f"bad kind {kind!r} or binding {binding!r}")
        name, truncated, removed = _clean_name_ex(raw_name, self.limits.max_name_chars)
        if not name or (address is None and location is None) or \
                (address is not None and not 0 <= address < ADDRESS_LIMIT):
            self.skipped += 1
            return False
        if len(self._symbols) >= self.limits.max_symbols:
            raise LimitError(f"the file lists more than {self.limits.max_symbols} symbols", line or None)
        if truncated:
            self.truncated_names += 1
        if removed:
            self.cleaned_names += 1
        if binding == LOCAL:
            self.locals += 1
        self._symbols.append(_map_symbol(name, address, location, kind, size, section, thumb, data_type, binding,
                                         origin, overlay, line, self.shared_name))
        return True

    def symbol_at(self, index: int) -> MapSymbol:
        """The symbol added ``index``-th (0-based)."""
        return self._symbols[index]

    def amend(self, index: int, *, address: Optional[int] = None, kind: Optional[str] = None,
              section: Optional[str] = None, thumb: Optional[bool] = None) -> None:
        """Settle the address, kind, section or Thumb flag of an added symbol once the reader knows them.

        Readers that can classify a symbol only after the whole file is read
        add it with provisional values and amend it afterwards (each symbol
        once), instead of re-sorting their tables for every symbol.
        """
        if kind is not None and kind not in KINDS:
            raise ValueError(f"bad kind {kind!r}")
        if address is not None and not 0 <= address < ADDRESS_LIMIT:
            raise ValueError("the address does not fit 64 bits")
        changes = {}
        if address is not None:
            changes["address"] = address
        if kind is not None:
            changes["kind"] = kind
        if section is not None:
            changes["section"] = self.shared_name(section, MAX_SECTION_NAME) or None
        if thumb is not None:
            changes["thumb"] = bool(thumb)
        if changes:
            self._symbols[index] = replace(self._symbols[index], **changes)

    def section(self, raw_name: str, *, number: Optional[int] = None, start: Optional[int] = None,
                size: Optional[int] = None, klass: Optional[str] = None, offset: Optional[int] = None,
                line: int = 0) -> bool:
        name = clean_name(raw_name, MAX_SECTION_NAME)[0]
        if not name:
            return False
        if len(self._sections) >= self.limits.max_sections:
            raise LimitError(f"the file lists more than {self.limits.max_sections} sections", line or None)
        if start is not None and not 0 <= start < ADDRESS_LIMIT:
            start = None
        if size is not None and not 0 <= size < ADDRESS_LIMIT:
            size = None
        self._sections.append(MapSection(name, number, start, size, klass, offset))
        return True

    def replace_sections(self, sections: List[MapSection]) -> None:
        """Swap in an updated section list (same length or shorter; used once a parser knows more)."""
        self._sections = list(sections[:self.limits.max_sections])

    @property
    def sections(self) -> Tuple[MapSection, ...]:
        return tuple(self._sections)

    def finish(self) -> ParsedMap:
        stats = Stats(self.lines, self.skipped, self.long_lines, self.constants, self.locals, self.truncated_names,
                      self.cleaned_names)
        return ParsedMap(self.dialect, self.title, tuple(self._symbols), tuple(self._sections),
                         self.preferred_base, self.arm_target, stats, tuple(self._warnings), self.warnings_dropped)


def _map_symbol(name: str, address: Optional[int], location: Optional[Tuple[int, int]], kind: str,
                size: Optional[int], section: Optional[str], thumb: bool, data_type: Optional[str], binding: str,
                origin: Optional[str], overlay: Optional[str], line: int,
                clean: Callable[[str, int], str]) -> MapSymbol:
    """A :class:`MapSymbol` with its optional fields settled: a size out of range, an unknown data type and empty
    texts become ``None`` (``""`` for the origin); section, origin and overlay names are cleaned and capped by
    ``clean`` (:meth:`Collector.shared_name`)."""
    if size is not None and not 0 < size < ADDRESS_LIMIT:
        size = None
    if data_type is not None and data_type not in DATA_TYPES and not _custom_type(data_type):
        data_type = None
    section = clean(section, MAX_SECTION_NAME) or None if section else None
    origin = clean(origin, MAX_ORIGIN) if origin else ""
    overlay = clean(overlay, MAX_OVERLAY) or None if overlay else None
    return MapSymbol(name, address, location, kind, size, section, bool(thumb), data_type, binding, origin, overlay,
                     line)


def _custom_type(data_type: Optional[str]) -> bool:
    """A named custom type from a splat list (``Vec3f``): a capitalized identifier of at most 64 characters."""
    return bool(data_type) and len(data_type) <= 64 and data_type[0].isupper() and data_type.isidentifier() \
        and data_type.isascii()
