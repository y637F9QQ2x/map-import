"""Offline stand-in for the parts of the Binary Ninja Python API used by this plugin (tests only).

Signatures follow the real API (checked against Binary Ninja 6.0's Python
sources by ``tests/test_api_conformance.py`` when an installation is present)
so that wrong argument lists fail here as they would in the product.
Module-level lists record what the plugin did; ``reset()`` clears every piece
of shared state between tests.

Behaviour modelled after the product where the plugin depends on it:
``undoable_transaction`` reverts every change when an exception leaves it;
``bulk_modify_symbols`` defers symbol updates, so symbol getters inside the
block return the state from before it; ``get_function_at`` without a
platform returns any function at the address; ``create_user_function``
returns ``None`` when the core refuses (here: an address outside every
segment) and ``define_user_data_var`` returns ``get_data_var_at(addr)``,
``None`` when nothing was defined; ``add_tag`` always adds a new tag (no
de-duplication) and ``get_tags_at`` lists them; ``store_metadata`` keeps
``bytes`` as raw data; ``query_metadata`` raises ``KeyError`` for a missing
key; ``get_text_line_input`` returns bytes.
"""

from __future__ import annotations

import enum
import json
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple

FAKE = True

# --------------------------------------------------------------------------- enums (names and values of the public API)


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


# --------------------------------------------------------------------------- shared recorder state

LOG: List[tuple] = []  # (level, text, logger)
MESSAGES: List[tuple] = []  # (title, text, buttons, icon)
REPORTS: List[tuple] = []  # (view or None, title, contents, plaintext)
PROMPTS: List[tuple] = []  # (function name, args)
RESPONSES: Dict[str, List[Any]] = {}
STATE: Dict[str, Any] = {"ui": False}
#: The fake demangler's table: mangled name -> qualified name ("ns::f"); see ``demangle_any``.
DEMANGLED: Dict[str, str] = {}


def queue_response(function: str, value: Any) -> None:
    """Script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str, args: tuple, default: Any = None) -> Any:
    PROMPTS.append((function, args))
    queue = RESPONSES.get(function)
    return queue.pop(0) if queue else default


def reset() -> None:
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    PROMPTS.clear()
    RESPONSES.clear()
    DEMANGLED.clear()
    STATE["ui"] = False
    PluginCommand.reset()
    Settings.reset()


# --------------------------------------------------------------------------- logging


def _logger(level: str) -> Callable[..., None]:
    def write(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text), logger))
    write.__name__ = f"log_{level}"
    return write


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")


# --------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable,
                             is_valid: Optional[Callable] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable,
                           is_valid: Optional[Callable] = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable,
                              is_valid: Optional[Callable] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        matches = [c for c in cls.registered if c["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# --------------------------------------------------------------------------- settings


class Settings:
    """Dict-backed settings; values are stored per (key, resource id)."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[tuple, Any] = {}

    def __init__(self, instance_id: str = "default", handle: Any = None) -> None:
        self.instance_id = instance_id

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key:
            return False
        for required in ("title", "type", "description"):
            if required not in props:
                raise ValueError(f"setting {key} lacks {required!r}")
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            raise ValueError(f"setting {key} has an invalid type")
        if "enum" in props and props.get("default") not in props["enum"]:
            raise ValueError(f"setting {key} has a default outside its enum")
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return sorted(self._schema)

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        return None if resource is None else id(resource)

    def _get(self, key: str, resource: Any, expected: str) -> Any:
        props = self._schema[key]
        if props["type"] != expected:
            raise TypeError(f"{key} is a {props['type']} setting, not {expected}")
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return self._values[(key, scope)]
        return props.get("default")

    def _set(self, key: str, value: Any, resource: Any, expected: str) -> bool:
        if self._schema.get(key, {}).get("type") != expected:
            raise TypeError(f"{key} is not a {expected} setting")
        self._values[(key, self._resource_id(resource))] = value
        return True

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, "boolean"))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, "string"))

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource, "boolean")

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), resource, "string")


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False
        self.progress_history: List[str] = [initial_progress_text]

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "progress" and "progress_history" in self.__dict__:
            self.__dict__["progress_history"].append(value)
        object.__setattr__(self, name, value)

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("get_open_filename_input", (prompt, ext))


def get_text_line_input(prompt: str, title: str) -> Optional[bytes]:
    """Like the product: the text comes back as bytes (a queued ``str`` is encoded)."""
    value = _answer("get_text_line_input", (prompt, title))
    return value.encode("utf-8") if isinstance(value, str) else value


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    return _answer("get_choice_input", (prompt, title, list(choices)))


def show_message_box(title: str, text: str, buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
                     icon: MessageBoxIcon = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    MESSAGES.append((title, text, buttons, icon))
    ok = buttons == MessageBoxButtonSet.OKButtonSet
    default = MessageBoxButtonResult.OKButton if ok else MessageBoxButtonResult.YesButton
    return _answer("show_message_box", (title, text), default)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((None, title, contents, plaintext))


# --------------------------------------------------------------------------- core objects


class Architecture:
    def __init__(self, name: str = "x86_64", address_size: int = 8,
                 endianness: Endianness = Endianness.LittleEndian) -> None:
        self.name = name
        self.address_size = address_size
        self.endianness = endianness

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class Platform:
    """A platform; ``thumb`` (test setup) is the platform an odd address selects, as armv7 selects thumb2."""

    def __init__(self, name: str, arch: Optional[Architecture] = None, thumb: Optional["Platform"] = None) -> None:
        self.name = name
        self.arch = arch
        self.thumb = thumb

    def get_associated_platform_by_address(self, addr: int) -> Tuple["Platform", int]:
        if addr & 1 and self.thumb is not None:
            return self.thumb, addr & ~1
        if self.name.startswith("thumb2"):
            return self, addr & ~1
        return self, addr

    def __repr__(self) -> str:
        return f"<platform: {self.name}>"


class QualifiedName:
    """Just enough of ``types.QualifiedName``: hashable, compares equal to its string form."""

    def __init__(self, name: Any = None) -> None:
        if isinstance(name, QualifiedName):
            self.name = list(name.name)
        elif isinstance(name, (list, tuple)):
            self.name = [str(n) for n in name]
        else:
            self.name = [] if name is None else [str(name)]

    def __str__(self) -> str:
        return "::".join(self.name)

    def __repr__(self) -> str:
        return repr(str(self))

    def __hash__(self) -> int:
        return hash(str(self))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, QualifiedName):
            return self.name == other.name
        if isinstance(other, str):
            return str(self) == other
        return NotImplemented


class Type:
    """A type: ``kind`` is ``int``, ``float``, ``char``, ``wchar`` or ``array``; ``width`` its size in bytes."""

    def __init__(self, kind: str, width: int, text: str, element: Optional["Type"] = None, count: int = 0,
                 signed: bool = False) -> None:
        self.kind = kind
        self.width = width
        self.text = text
        self.element = element
        self.count = count
        self.signed = signed

    @staticmethod
    def array(type: "Type", count: int) -> "Type":
        if not isinstance(type, Type) or isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise TypeError("Type.array needs a Type and a count")
        return Type("array", type.width * count, f"{type.text}[{count:#x}]", type, count)

    @staticmethod
    def char(alternate_name: str = "") -> "Type":
        return Type("char", 1, alternate_name or "char")

    @staticmethod
    def int(width: int, sign: bool = True, alternate_name: str = "") -> "Type":
        if width not in (1, 2, 4, 8, 16):
            raise ValueError("unsupported integer width")
        return Type("int", width, alternate_name or f"{'' if sign else 'u'}int{8 * width}_t", signed=bool(sign))

    @staticmethod
    def float(width: int, alternate_name: str = "") -> "Type":
        if width not in (2, 4, 8, 10, 16):
            raise ValueError("unsupported float width")
        return Type("float", width, alternate_name or {4: "float", 8: "double"}.get(width, f"float{8 * width}"))

    @staticmethod
    def wide_char(width: int, alternate_name: str = "") -> "Type":
        if width not in (1, 2, 4):
            raise ValueError("unsupported wide character width")
        return Type("wchar", width, alternate_name or f"wchar{8 * width}")

    def __str__(self) -> str:
        return self.text

    def __repr__(self) -> str:
        return f"<type: {self.text}>"


class DemangleResult(NamedTuple):
    type: Optional[Type]
    name: QualifiedName


class DemanglerConfig:
    def __init__(self, arch_or_platform: Any = None, view: Any = None, simplify: bool = False) -> None:
        self.platform = arch_or_platform
        self.view = view
        self.simplify_templates = simplify

    @classmethod
    def for_binary_view(cls, view: "BinaryView") -> "DemanglerConfig":
        if not isinstance(view, BinaryView):
            raise TypeError("view must be a BinaryView")
        return cls(view.platform, view)


def demangle_any(mangled_name: str, config: Optional[DemanglerConfig] = None) -> Optional[DemangleResult]:
    """The fake demangler: names listed in :data:`DEMANGLED` demangle, every other name does not."""
    if config is not None and not isinstance(config, DemanglerConfig):
        raise TypeError("config must be a DemanglerConfig")
    text = DEMANGLED.get(mangled_name)
    if text is None:
        return None
    return DemangleResult(None, QualifiedName(text.split("::")))


class CoreSymbol:
    def __init__(self, sym_type: SymbolType, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Optional[SymbolBinding] = None, namespace: Any = None,
                 ordinal: int = 0, auto: bool = False) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        self.type = SymbolType(sym_type)
        self.address = addr
        self.short_name = short_name
        self.full_name = full_name if full_name is not None else short_name
        self.raw_name = raw_name if raw_name is not None else self.full_name
        self.binding = binding if binding is not None else SymbolBinding.NoBinding
        self.namespace = namespace
        self.ordinal = ordinal
        self.auto = auto

    @property
    def name(self) -> str:
        return self.raw_name

    def __repr__(self) -> str:
        return f"<{self.type.name}: {self.name!r} @ {self.address:#x}{' (auto)' if self.auto else ''}>"


class Symbol(CoreSymbol):
    def __init__(self, sym_type, addr, short_name, full_name=None, raw_name=None, binding=None, namespace=None,
                 ordinal=0):
        for value in (short_name, full_name, raw_name):
            if value is not None and not isinstance(value, str):
                raise TypeError("symbol names are strings")
        if binding is not None and not isinstance(binding, SymbolBinding):
            raise TypeError("binding must be a SymbolBinding")
        super().__init__(sym_type, addr, short_name, full_name, raw_name, binding, namespace, ordinal, auto=False)


def auto_symbol(sym_type: SymbolType, addr: int, name: str, full_name: Optional[str] = None,
                raw_name: Optional[str] = None) -> CoreSymbol:
    """Test helper: a symbol as analysis or a loader would create it."""
    return CoreSymbol(sym_type, addr, name, full_name, raw_name, auto=True)


class Segment:
    def __init__(self, start: int, length: int,
                 flags: int = SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable) -> None:
        self._start = start
        self._length = length
        self.flags = int(flags)

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def executable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentExecutable)

    @property
    def readable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentWritable)

    def __repr__(self) -> str:
        return f"<segment: {self.start:#x}-{self.end:#x}>"


class Section:
    def __init__(self, name: str, start: int, length: int,
                 semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> None:
        self._name = name
        self._start = start
        self._length = length
        self._semantics = semantics

    @property
    def name(self) -> str:
        return self._name

    @property
    def start(self) -> int:
        return self._start

    @property
    def length(self) -> int:
        return self._length

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def semantics(self) -> SectionSemantics:
        return self._semantics


class FileMetadata:
    _next_session = [1]

    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self._session_id = FileMetadata._next_session[0]
        FileMetadata._next_session[0] += 1

    @property
    def session_id(self) -> int:
        return self._session_id


class DataVariable:
    def __init__(self, address: int, type_obj: Type, auto_discovered: bool = False) -> None:
        self.address = address
        self.type = type_obj
        self.auto_discovered = auto_discovered


class Function:
    def __init__(self, view: "BinaryView", start: int, platform: Optional[Platform] = None, auto: bool = True) -> None:
        self._view = view
        self._start = start
        self._platform = platform
        self.auto = auto

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def platform(self) -> Optional[Platform]:
        return self._platform

    def __repr__(self) -> str:
        return f"<func: {self._platform.name if self._platform else '?'}@{self._start:#x}>"


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str, user: bool) -> None:
        self.type = tag_type
        self.data = data
        self.user = user


_METADATA_TYPES = (str, bytes, int, float, bool, list, tuple, dict)


def _check_metadata(value: Any, depth: int = 0) -> None:
    if depth > 64:
        raise ValueError("metadata nests too deeply")
    if value is None or not isinstance(value, _METADATA_TYPES):
        raise ValueError(f"{type(value).__name__} cannot be stored as metadata")
    if isinstance(value, int) and not isinstance(value, bool) and not -(1 << 63) <= value < (1 << 64):
        raise ValueError("integer metadata must fit in 64 bits")
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_metadata(item, depth + 1)
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("metadata dictionary keys must be strings")
            _check_metadata(item, depth + 1)


def _copy_metadata(value: Any) -> Any:
    """What ``Metadata(value).value`` gives back: tuples become lists, ``bytes`` stay raw data."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, (list, tuple)):
        return [_copy_metadata(item) for item in value]
    if isinstance(value, dict):
        return {key: _copy_metadata(item) for key, item in value.items()}
    return value


class BinaryView:
    """A view with the subset of ``BinaryView`` used by the plugin (no bytes are needed)."""

    def __init__(self, *, start: int = 0, length: int = 0x1000, arch: Optional[Architecture] = None,
                 platform: Optional[Platform] = None, segments: Optional[Sequence[Segment]] = None,
                 sections: Optional[Sequence[Section]] = None, image_base: Optional[int] = None,
                 filename: str = "sample.bin") -> None:
        self._start = start
        self._length = length
        self.arch = arch if arch is not None else Architecture()
        self.platform = platform
        self._image_base = start if image_base is None else image_base
        self.file = FileMetadata(filename)
        self._segments = list(segments) if segments is not None else [Segment(start, length)]
        self._sections = {s.name: s for s in (sections or [])}
        self._functions: Dict[int, List[Function]] = {}
        self._user_symbols: Dict[int, CoreSymbol] = {}
        self._auto_symbols: Dict[int, CoreSymbol] = {}
        self._metadata: Dict[str, Any] = {}
        self.data_vars: Dict[int, DataVariable] = {}
        self.tag_types: Dict[str, TagType] = {}
        self.tags: Dict[int, List[Tag]] = {}
        self.undo_groups = 0
        self.open_undo: Optional[str] = None
        self.mutations: List[tuple] = []
        self.reverted = 0
        self.bulk_depth = 0
        self.bulk_blocks = 0
        self._pending_symbols: Dict[int, CoreSymbol] = {}
        self.analysis_updates = 0
        self._session: Dict[str, Any] = {}
        self._snapshots: List[tuple] = []

    # -- state snapshots for revert
    def _snapshot(self) -> tuple:
        return (dict(self._user_symbols), {a: list(f) for a, f in self._functions.items()}, dict(self.data_vars),
                {a: list(t) for a, t in self.tags.items()}, dict(self.tag_types), dict(self._metadata))

    def _restore(self, snap: tuple) -> None:
        (self._user_symbols, self._functions, self.data_vars, self.tags, self.tag_types, self._metadata) = snap
        self._pending_symbols = {}
        self.reverted += 1

    @property
    def session_data(self) -> Dict[str, Any]:
        return self._session

    # -- geometry
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    def __len__(self) -> int:
        return self._length

    @property
    def image_base(self) -> int:
        return self._image_base

    @property
    def address_size(self) -> int:
        return self.arch.address_size if self.arch is not None else 8

    @property
    def endianness(self) -> Endianness:
        return self.arch.endianness if self.arch is not None else Endianness.LittleEndian

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    @property
    def sections(self) -> Dict[str, Section]:
        return dict(self._sections)

    # -- functions
    @property
    def functions(self) -> List[Function]:
        return [f for a in sorted(self._functions) for f in self._functions[a]]

    def add_fake_function(self, start: int, platform: Optional[Platform] = None) -> Function:
        """Test helper (not part of the real API): a function found by analysis."""
        func = Function(self, start, platform or self.platform)
        self._functions.setdefault(start, []).append(func)
        return func

    def get_functions_at(self, addr: int) -> List[Function]:
        return list(self._functions.get(addr, []))

    def get_function_at(self, addr: int, plat: Optional[Platform] = None) -> Optional[Function]:
        found = self._functions.get(addr, [])
        if plat is not None:
            found = [f for f in found if f.platform is plat]
        return found[0] if found else None

    def is_mapped(self, addr: int) -> bool:
        """Test helper (not part of the real API): whether a segment holds ``addr`` (the whole view without any)."""
        if not self._segments:
            return self.start <= addr < self.end
        return any(segment.start <= addr < segment.end for segment in self._segments)

    def create_user_function(self, addr: int, plat: Optional[Platform] = None) -> Optional[Function]:
        platform = plat if plat is not None else self.platform
        if platform is None:
            raise Exception("Attempting to create a function without a platform")
        if not isinstance(platform, Platform):
            raise TypeError("plat must be a Platform")
        if not self.is_mapped(addr):
            return None  # BNCreateUserFunction refuses; the API returns None
        existing = self.get_function_at(addr, platform)
        if existing is not None:
            return existing
        func = Function(self, addr, platform, auto=False)
        self._functions.setdefault(addr, []).append(func)
        self.mutations.append(("function", addr, platform.name))
        return func

    # -- symbols
    @contextmanager
    def bulk_modify_symbols(self) -> Iterator[None]:
        """Symbol changes made in the block are applied when it ends (getters see the earlier state)."""
        self.bulk_depth += 1
        self.bulk_blocks += 1
        try:
            yield
        finally:
            self.bulk_depth -= 1
            if not self.bulk_depth:
                self._user_symbols.update(self._pending_symbols)
                self._pending_symbols = {}

    def define_user_symbol(self, sym: CoreSymbol) -> None:
        if not isinstance(sym, CoreSymbol):
            raise TypeError("define_user_symbol needs a Symbol")
        target = self._pending_symbols if self.bulk_depth else self._user_symbols
        target[sym.address] = sym
        self.mutations.append(("symbol", sym.address, bool(self.bulk_depth)))

    def define_auto_symbol(self, sym: CoreSymbol) -> None:
        sym.auto = True
        self._auto_symbols[sym.address] = sym

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[CoreSymbol]:
        return self._user_symbols.get(addr) or self._auto_symbols.get(addr)

    def get_symbols(self, start: Optional[int] = None, length: Optional[int] = None,
                    namespace: Any = None) -> List[CoreSymbol]:
        addresses = sorted(set(self._user_symbols) | set(self._auto_symbols))
        if start is not None:
            end = start + (length if length is not None else 1)
            addresses = [a for a in addresses if start <= a < end]
        return [s for s in (self.get_symbol_at(a) for a in addresses) if s is not None]

    # -- data variables
    def define_user_data_var(self, addr: int, var_type: Any, name: Any = None) -> Optional[DataVariable]:
        if not isinstance(var_type, Type):
            raise TypeError("define_user_data_var needs a Type")
        if self.is_mapped(addr):
            self.data_vars[addr] = DataVariable(addr, var_type, False)
            self.mutations.append(("data_var", addr))
        return self.get_data_var_at(addr)

    def define_auto_data_var(self, addr: int, var_type: Type) -> None:
        self.data_vars[addr] = DataVariable(addr, var_type, True)

    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self.data_vars.get(addr)

    # -- tags
    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self.tag_types.get(name)

    def create_tag_type(self, name: str, icon: str) -> TagType:
        if not isinstance(name, str) or not isinstance(icon, str):
            raise TypeError("tag type name and icon are strings")
        self.tag_types[name] = TagType(name, icon)
        self.mutations.append(("tag_type", name))
        return self.tag_types[name]

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        """Like the product: always a new tag, even when an identical one is there."""
        tag_type = self.get_tag_type(tag_type_name)
        if tag_type is None:
            return
        self.tags.setdefault(addr, []).append(Tag(tag_type, data, user))
        self.mutations.append(("tag", addr))

    def get_tags_at(self, addr: int, auto: Optional[bool] = None) -> List[Tag]:
        """The data tags at ``addr``: all of them, only automatic ones (``auto=True``) or only user ones."""
        return [tag for tag in self.tags.get(addr, []) if auto is None or tag.user is not auto]

    # -- analysis
    def update_analysis(self) -> None:
        self.analysis_updates += 1

    # -- metadata
    def store_metadata(self, key: str, md: Any,
                       flags: Any = MetadataStoreFlag.MetadataStorePersistent
                       | MetadataStoreFlag.MetadataStoreMarksAnalysisChanged,
                       isAuto: Optional[bool] = None) -> None:
        _check_metadata(md)
        self._metadata[key] = _copy_metadata(md)

    def query_metadata(self, key: str) -> Any:
        if key not in self._metadata:
            raise KeyError(key)
        return self._metadata[key]

    def remove_metadata(self, key: str) -> None:
        self._metadata.pop(key, None)

    # -- undo (an exception inside a transaction reverts it, as in Binary Ninja)
    @contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        self.undo_groups += 1
        self.open_undo = "transaction"
        snap = self._snapshot()
        try:
            yield
        except Exception:
            self._restore(snap)
            raise
        finally:
            self.open_undo = None

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self.open_undo = f"undo-{self.undo_groups}"
        self._snapshots.append(self._snapshot())
        return self.open_undo

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_groups += 1
        self.open_undo = None
        if self._snapshots:
            self._snapshots.pop()

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        self.open_undo = None
        if self._snapshots:
            self._restore(self._snapshots.pop())

    # -- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))


FakeBinaryView = BinaryView
