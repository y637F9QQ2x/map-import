"""Binary Ninja glue: the view's layout and existing names for the core, and the plan written back as one undo step."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import AbstractSet, Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

import binaryninja as bn

from .core.errors import AnalysisCancelled
from .core.importer import Analysis
from .core.model import DATA, DATA_TYPES, FUNCTION, LOCAL, WEAK, demangle_candidate
from .core.plan import WRITE_OUTCOMES, Decision, Existing, PlanOptions, PlannedSymbol, Tally, decide, kept_tag_text
from .core.rebase import Region, ViewLayout, ViewSection
from .core.report import METADATA_KEY, NAMES_KEY, decode_names, encode_names_counted, merge_state, name_digest, plain

__all__ = [
    "LOGGER_NAME", "METADATA_KEY", "NAMES_KEY", "TAG_ICON", "TAG_TYPE", "ApplySummary", "Demangler",
    "UnreadableState", "apply_plan",
    "data_type", "layout_from_view", "log", "read_existing", "show_message", "show_report", "store_record",
    "stored_names", "stored_state", "ui_enabled",
]

LOGGER_NAME = "Symbol Map Import"
#: Tag type placed on addresses whose user name was kept although the map names them differently.
TAG_TYPE = "Map Name Kept"
TAG_ICON = "\U0001F4CC"
MAX_LOGGED_ERRORS = 20
#: Architectures whose views can hold Thumb functions next to Arm ones.
THUMB_ARCHITECTURES = frozenset({"armv7", "armv7eb", "thumb2", "thumb2eb"})
_POLL = 1024

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]


# --------------------------------------------------------------------------- logging / UI


def _encodable(text: str) -> str:
    """``text`` as Binary Ninja can take it: it encodes every string as strict UTF-8, so a lone surrogate (an
    undecodable file name quoted in an error message) becomes ``?`` instead of raising."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8")
    return text


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(_encodable(message), LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if error:
        icon = bn.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = bn.MessageBoxIcon.WarningIcon
    else:
        icon = bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(_encodable(title), _encodable(text), bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


# --------------------------------------------------------------------------- view -> core inputs


def _semantics(value: Any) -> str:
    semantics = getattr(bn, "SectionSemantics", None)
    if semantics is None:
        return "default"
    table = (("ReadOnlyCodeSectionSemantics", "code"), ("ReadOnlyDataSectionSemantics", "rodata"),
             ("ReadWriteDataSectionSemantics", "rwdata"), ("ExternalSectionSemantics", "external"))
    for member, name in table:
        if value == getattr(semantics, member, None):
            return name
    return "default"


def layout_from_view(bv) -> ViewLayout:
    """The view's segments, sections, image base, address size and whether it can hold Thumb code."""
    regions = [Region(int(s.start), int(s.end), bool(getattr(s, "readable", True)), bool(getattr(s, "writable", False)),
                      bool(getattr(s, "executable", False)))
               for s in (getattr(bv, "segments", None) or [])]
    if not regions:  # a view without segments: everything is mapped and nothing is known about it
        regions = [Region(int(bv.start), int(bv.end), True, True, True)]
    sections = [ViewSection(str(name), int(section.start), int(section.end),
                            _semantics(getattr(section, "semantics", None)))
                for name, section in sorted((getattr(bv, "sections", None) or {}).items())]
    image_base = getattr(bv, "image_base", None)
    size = getattr(bv, "address_size", None)
    if size not in (1, 2, 4, 8):
        size = 8
    arch = str(getattr(getattr(bv, "arch", None), "name", "") or "")
    thumb = getattr(bv, "platform", None) is not None and arch in THUMB_ARCHITECTURES
    return ViewLayout.build(int(bv.start), int(bv.end), int(image_base) if isinstance(image_base, int) else None,
                            int(size), thumb, regions, sections)


def _symbol_class(symbol_type: Any) -> str:
    kinds = bn.SymbolType
    if symbol_type in (kinds.FunctionSymbol, kinds.LibraryFunctionSymbol, kinds.SymbolicFunctionSymbol):
        return "function"
    if symbol_type == kinds.DataSymbol:
        return "data"
    if symbol_type in (kinds.ImportAddressSymbol, kinds.ImportedFunctionSymbol, kinds.ImportedDataSymbol,
                       kinds.ExternalSymbol):
        return "import"
    if symbol_type == kinds.LocalLabelSymbol:
        return "label"
    return "other"


def _kept_tags(bv, address: int) -> Tuple[str, ...]:
    """The texts of the "Map Name Kept" tags already at ``address`` (none when the API cannot tell)."""
    getter = getattr(bv, "get_tags_at", None)
    if not callable(getter):
        return ()
    try:
        tags = getter(address)
        return tuple(str(tag.data) for tag in tags or () if getattr(tag.type, "name", None) == TAG_TYPE)
    except Exception as exc:  # an API difference only disables the duplicate check
        log("debug", f"could not read the tags at {address:#x}: {exc}")
        return ()


def read_existing(bv, address: int, imported: AbstractSet[bytes] = frozenset()) -> Existing:
    """The symbol, function and data variable the view has at ``address``.

    For a user symbol it also tells whether an earlier import applied its
    name (its digest is in ``imported``) and which "Map Name Kept" tags the
    address already has.
    """
    symbol = bv.get_symbol_at(address)
    has_function = bv.get_function_at(address) is not None
    has_variable = bv.get_data_var_at(address) is not None
    if symbol is None:
        return Existing(None, False, None, has_function, has_variable)
    names = tuple(str(value) for value in (getattr(symbol, attr, None) for attr in
                                           ("raw_name", "full_name", "short_name", "name")) if value)
    auto = bool(getattr(symbol, "auto", False))
    symbol_class = _symbol_class(symbol.type)
    was_imported = False
    tags: Tuple[str, ...] = ()
    if not auto and symbol_class != "import":
        was_imported = bool(imported) and any(name_digest(address, name) in imported for name in names)
        tags = _kept_tags(bv, address)
    return Existing(str(symbol.name), auto, symbol_class, has_function, has_variable, names, was_imported, tags)


# --------------------------------------------------------------------------- names and types


class Demangler:
    """``demangler(name)``: ``(short, full)`` from Binary Ninja's demanglers, or ``None``.

    Binary Ninja 6.0's ``demangle_any`` tries every registered demangler
    (Microsoft, GNU, Rust, Swift and plugins such as Legacy Demangler).  A
    missing API only disables demangling; repeated failures switch it off.
    Names longer than 1024 characters or deeply nested ones
    (:func:`~.core.model.demangle_candidate`) are never handed to the native
    demanglers, which recurse per nesting level.
    """

    MAX_FAILURES = 20

    def __init__(self, bv, enabled: bool = True) -> None:
        self.call = getattr(bn, "demangle_any", None) if enabled else None
        self.config = None
        self.failures = 0
        self.count = 0
        if not callable(self.call):
            self.call = None
            return
        config_type = getattr(bn, "DemanglerConfig", None)
        factory = getattr(config_type, "for_binary_view", None)
        if callable(factory):
            try:
                self.config = factory(bv)
            except Exception as exc:  # a view the configuration cannot describe: use the defaults
                log("debug", f"demangler configuration unavailable: {exc}")

    def __call__(self, name: str) -> Optional[Tuple[str, str]]:
        if self.call is None or not demangle_candidate(name):
            return None
        try:
            result = self.call(name, self.config) if self.config is not None else self.call(name)
        except Exception as exc:
            self.failures += 1
            if self.failures >= self.MAX_FAILURES:
                log("warn", f"demangling switched off after {self.failures} failures (last: {exc})")
                self.call = None
            return None
        qualified = getattr(result, "name", None) if result is not None else None
        text = plain(qualified, 4096) if qualified is not None else ""
        if not text or text == name:
            return None
        self.count += 1
        return text, text


_INT_TYPES = {"u8": (1, False), "s8": (1, True), "u16": (2, False), "s16": (2, True), "u32": (4, False),
              "s32": (4, True), "u64": (8, False), "s64": (8, True)}


def data_type(item: PlannedSymbol):
    """The Binary Ninja type of a planned data variable (``var_size`` bytes; element types where they divide it)."""
    size = item.var_size or 0
    kind = item.data_type
    element = DATA_TYPES.get(kind or "", 0)
    if kind in ("string", "sjis") or (kind == "char" and size > 1):
        return bn.Type.array(bn.Type.char(), size)
    if kind == "char":
        return bn.Type.char()
    if kind == "wstring" and size % 2 == 0:
        return bn.Type.array(bn.Type.wide_char(2), size // 2)
    base = None
    if kind in _INT_TYPES:
        width, sign = _INT_TYPES[kind]
        base = bn.Type.int(width, sign)
    elif kind in ("f32", "f64"):
        base = bn.Type.float(element)
    if base is not None and element and size % element == 0:
        return base if size == element else bn.Type.array(base, size // element)
    return bn.Type.array(bn.Type.int(1, False), size)


# --------------------------------------------------------------------------- applying


@dataclass
class ApplySummary:
    tally: Tally = field(default_factory=Tally)
    applied: bool = False
    cancelled: bool = False
    reverted: bool = False
    no_platform: bool = False
    demangled: int = 0
    #: Entries (name digests of this import or earlier ones, some possibly no longer applied) that the record of
    #: applied names had no room left for.
    names_untracked: int = 0
    #: Why the record of applied names could not be stored ("" when it was stored or nothing needed storing).
    names_store_error: str = ""


class _UndoState:
    reverted = False


@contextmanager
def _undo_group(bv) -> Iterator[_UndoState]:
    """One undo step; an exception inside reverts every change made in it (where the API allows)."""
    state = _UndoState()
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        try:
            with transaction():
                yield state
        except Exception:
            state.reverted = True
            raise
        return
    begin = getattr(bv, "begin_undo_actions", None)
    token = begin() if callable(begin) else None
    try:
        yield state
    except Exception:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            revert(token)
            state.reverted = True
        else:
            _commit(bv, token)
        raise
    _commit(bv, token)


def _commit(bv, token) -> None:
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit(token)


@contextmanager
def _bulk_symbols(bv) -> Iterator[None]:
    factory = getattr(bv, "bulk_modify_symbols", None)
    if callable(factory):
        with factory():
            yield
    else:
        yield


class _Writer:
    """Writes one kind of change at a time and counts it; a failing write never stops the batch."""

    def __init__(self, bv, layout: ViewLayout, tally: Tally, cancelled: Cancelled, demangler: Demangler) -> None:
        self.bv = bv
        self.layout = layout
        self.tally = tally
        self.cancelled = cancelled
        self.demangler = demangler
        self.tag_ready: Optional[bool] = None

    def poll(self, index: int) -> None:
        if index % _POLL == 0 and self.cancelled is not None and self.cancelled():
            raise AnalysisCancelled("cancelled while applying")

    def error(self, text: str) -> None:
        self.tally.errors += 1
        if self.tally.errors <= MAX_LOGGED_ERRORS:
            log("warn", text)
        elif self.tally.errors == MAX_LOGGED_ERRORS + 1:
            log("warn", f"more errors follow; only the first {MAX_LOGGED_ERRORS} are logged")

    def symbol(self, item: PlannedSymbol) -> bool:
        """Name ``item.address``; whether the name was written."""
        if item.kind == FUNCTION:
            symbol_type = bn.SymbolType.FunctionSymbol
        elif item.kind == DATA:
            symbol_type = bn.SymbolType.DataSymbol
        else:
            region = self.layout.region_at(item.address)
            in_code = region is not None and region.x
            symbol_type = bn.SymbolType.LocalLabelSymbol if in_code else bn.SymbolType.DataSymbol
        if item.binding == LOCAL:
            binding = bn.SymbolBinding.LocalBinding
        elif item.binding == WEAK:
            binding = bn.SymbolBinding.WeakBinding
        else:
            binding = bn.SymbolBinding.GlobalBinding
        demangled = self.demangler(item.name)
        short, full = demangled if demangled is not None else (item.short, item.name)
        try:
            self.bv.define_user_symbol(bn.Symbol(symbol_type, item.address, short, full, item.name, binding))
        except Exception as exc:
            self.error(f"could not name {item.address:#x} {plain(item.name, 200)!r}: {exc}")
            return False
        self.tally.names += 1
        return True

    def function(self, item: PlannedSymbol) -> None:
        platform = getattr(self.bv, "platform", None)
        if platform is None:
            return
        address = item.address
        try:
            if item.thumb:
                associated = getattr(platform, "get_associated_platform_by_address", None)
                if callable(associated):
                    platform, address = associated(item.address | 1)
            created = self.bv.create_user_function(address, platform)
        except Exception as exc:
            self.error(f"could not create a function at {item.address:#x}: {exc}")
            return
        if created is None:  # Binary Ninja returns None when the core refuses the function
            self.error(f"could not create a function at {item.address:#x}")
            return
        self.tally.functions += 1

    def variable(self, item: PlannedSymbol) -> None:
        try:
            defined = self.bv.define_user_data_var(item.address, data_type(item))
        except Exception as exc:
            self.error(f"could not define data at {item.address:#x}: {exc}")
            return
        if defined is None:  # define_user_data_var returns get_data_var_at(addr): None when nothing was defined
            self.error(f"could not define data at {item.address:#x}")
            return
        self.tally.variables += 1

    def tag(self, item: PlannedSymbol, existing: Existing) -> None:
        try:
            if self.tag_ready is None:
                if self.bv.get_tag_type(TAG_TYPE) is None:
                    self.bv.create_tag_type(TAG_TYPE, TAG_ICON)
                self.tag_ready = True
            self.bv.add_tag(item.address, TAG_TYPE, kept_tag_text(item, existing), True)
            self.tally.tags += 1
        except Exception as exc:
            self.error(f"could not tag {item.address:#x}: {exc}")


def _decide_all(bv, items, options: PlanOptions, tally: Tally, progress: Progress, cancelled: Cancelled,
                imported: AbstractSet[bytes] = frozenset()) -> List[Tuple[PlannedSymbol, Existing, Decision]]:
    """Read what the view has at every planned address (before any change) and decide."""
    possible = getattr(bv, "platform", None) is not None
    work: List[Tuple[PlannedSymbol, Existing, Decision]] = []
    total = len(items)
    for index, item in enumerate(items):
        if index % _POLL == 0:
            if cancelled is not None and cancelled():
                raise AnalysisCancelled("cancelled while reading the view")
            if progress is not None and index:
                progress(f"Comparing with the view ({index}/{total})")
        existing = read_existing(bv, item.address, imported)
        decision = decide(item, existing, options, functions_possible=possible)
        tally.add(item, existing, decision)
        if decision.outcome in WRITE_OUTCOMES or decision.create_function or decision.define_variable \
                or decision.tag:
            work.append((item, existing, decision))
    return work


def stored_names(bv) -> AbstractSet[bytes]:
    """The digests of the names earlier imports applied to ``bv`` (none when absent or unreadable)."""
    getter = getattr(bv, "query_metadata", None)
    if not callable(getter):
        return frozenset()
    try:
        return decode_names(getter(NAMES_KEY))
    except Exception:  # KeyError when absent; any other failure counts as absent too
        return frozenset()


def _store_names(bv, imported: AbstractSet[bytes], added: List[bytes], removed: Set[bytes], summary: ApplySummary,
                 progress: Progress = None) -> None:
    """Record the names this run applied, so that a later import may replace them.

    A failure, and names of earlier imports the capped record no longer
    holds, are logged as warnings and noted in ``summary`` (a later import
    keeps such names as user names).
    """
    if not added and not removed:
        return
    if progress is not None:
        progress("Recording applied names")
    try:
        packed, dropped = encode_names_counted(imported, added, removed)
        bv.store_metadata(NAMES_KEY, packed)
    except Exception as exc:
        summary.names_store_error = plain(exc, 256) or type(exc).__name__
        log("warn", f"could not store the applied names: {summary.names_store_error}; a later import keeps the "
                    "names this import applied as user names")
        return
    if dropped:
        summary.names_untracked = dropped
        log("warn", f"{dropped} entries of the record of applied names were dropped (the record is full); a later "
                    "import keeps the names they stand for, if still applied, as user names")


def apply_plan(bv, analysis: Analysis, layout: ViewLayout, options: PlanOptions = PlanOptions(), *,
               dry_run: bool = False, demangle: bool = True, progress: Progress = None,
               cancelled: Cancelled = None) -> ApplySummary:
    """Compare the plan with the view and, unless ``dry_run``, apply it as one undo step.

    Symbol writes run inside ``bulk_modify_symbols``; functions, data
    variables, tags and the record of applied names (``map_import.names``,
    which lets a later import replace them) follow in the same undo group.
    Cancelling reverts every change of the run; a failing write is counted
    and the batch goes on.
    """
    summary = ApplySummary()
    tally = summary.tally
    summary.no_platform = getattr(bv, "platform", None) is None
    imported = stored_names(bv)
    work = _decide_all(bv, analysis.plan.items, options, tally, progress, cancelled, imported)
    if dry_run:
        tally.names = sum(1 for _item, _existing, d in work if d.outcome in WRITE_OUTCOMES)
        tally.functions = sum(1 for _item, _existing, d in work if d.create_function)
        tally.variables = sum(1 for _item, _existing, d in work if d.define_variable)
        tally.tags = sum(1 for _item, _existing, d in work if d.tag)
        return summary
    writer = _Writer(bv, layout, tally, cancelled, Demangler(bv, demangle))
    state = _UndoState()
    total = len(work)
    added: List[bytes] = []
    removed: Set[bytes] = set()
    try:
        with _undo_group(bv) as state:
            try:
                with _bulk_symbols(bv):
                    for index, (item, existing, decision) in enumerate(work):
                        writer.poll(index)
                        if progress is not None and index and index % _POLL == 0:
                            progress(f"Naming symbols ({index}/{total})")
                        if decision.outcome in WRITE_OUTCOMES and writer.symbol(item):
                            added.append(name_digest(item.address, item.name))
                            if decision.outcome == "rename-import":
                                removed.update(name_digest(item.address, name) for name in existing.names)
                for index, (item, existing, decision) in enumerate(work):
                    writer.poll(index)
                    if progress is not None and index and index % _POLL == 0:
                        progress(f"Creating functions and data ({index}/{total})")
                    if decision.create_function:
                        writer.function(item)
                    if decision.define_variable:
                        writer.variable(item)
                    if decision.tag:
                        writer.tag(item, existing)
            except AnalysisCancelled:
                summary.cancelled = True
                raise
            _store_names(bv, imported, added, removed, summary, progress)
    except AnalysisCancelled:
        summary.reverted = state.reverted
        log("warn", "cancelled while applying; every change of this run was undone" if summary.reverted else
            "cancelled while applying; the changes made so far are kept (use Undo to revert them)")
        summary.applied = not summary.reverted
        if summary.applied:
            _store_names(bv, imported, added, removed, summary, progress)
        return summary
    summary.applied = True
    summary.demangled = writer.demangler.count
    updater = getattr(bv, "update_analysis", None)
    if callable(updater):
        try:
            updater()
        except Exception as exc:
            log("debug", f"could not start analysis: {exc}")
    return summary


# --------------------------------------------------------------------------- stored history (view metadata)


@dataclass(frozen=True)
class UnreadableState:
    """What :func:`stored_state` returns when reading the history failed (it may exist and must not be overwritten)."""

    error: str


def stored_state(bv) -> Any:
    """``bv.query_metadata(METADATA_KEY)`` (the core validates it), ``None`` when absent, or an
    :class:`UnreadableState` when the read itself failed."""
    getter = getattr(bv, "query_metadata", None)
    if not callable(getter):
        return None
    try:
        return getter(METADATA_KEY)
    except KeyError:
        return None
    except Exception as exc:
        return UnreadableState(plain(exc, 256) or type(exc).__name__)


def store_record(bv, record: Dict[str, Any]) -> bool:
    """Add ``record`` to the import history in the view's metadata (corrupt or newer history is replaced).

    When the stored history cannot be read at all, nothing is stored (it is
    not overwritten) and ``False`` is returned.
    """
    old = stored_state(bv)
    if isinstance(old, UnreadableState):
        log("warn", f"could not read the stored import history ({old.error}); this import was not added to it")
        return False
    try:
        bv.store_metadata(METADATA_KEY, merge_state(old, record))
    except Exception as exc:
        log("warn", f"could not store metadata: {exc}")
        return False
    return True
