"""Plugin registration (commands, settings) and the command implementations.

Both commands ask for a file and an address mapping on the main thread, then
read, analyze and apply in a cancellable background task.  Only one task
runs per view at a time.  :func:`run_import` is the same import for scripts
and headless use.
"""

from __future__ import annotations

import functools
import json
import os
import stat
import threading
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.detect import DIALECTS
from .core.errors import AnalysisCancelled, LimitError, ParseError, UnsupportedFormat
from .core.importer import AS_LISTED, AUTO, analyze
from .core.model import FUNCTION
from .core.plan import PlanOptions
from .core.rebase import MappingRequest
from .core.report import (ReportContext, markdown_report, plain, plaintext_report, previous_import, replaced_records,
                          state_record)
from .core.text import Limits, parse_offset

__all__ = ["COMMANDS", "MENU", "SETTINGS", "SETTINGS_GROUP", "ImportTask", "Options", "import_command",
           "preview_command", "register", "run_import"]

MENU = "Symbol Map Import"
SETTINGS_GROUP = "map_import"
FILE_FILTER = "Symbol maps (*.map *.txt *.sym *.lst);;All files (*)"
MAPPING_CHOICES = ("Automatic (closest fit)", "As listed in the file", "Add an offset...")
FORMATS = ("auto",) + tuple(dialect for dialect, _title in DIALECTS)

_REGISTERED = False
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("createFunctions", {
        "title": "Create functions",
        "type": "boolean",
        "default": True,
        "description": ("Create a function at every code symbol of the map that has none (Thumb functions on the "
                        "Thumb platform)."),
    }),
    ("defineVariables", {
        "title": "Define data variables",
        "type": "boolean",
        "default": True,
        "description": ("Define a data variable at every data symbol whose size or type the map states, where the "
                        "view has none."),
    }),
    ("replaceAutoNames", {
        "title": "Replace automatic names",
        "type": "boolean",
        "default": True,
        "description": ("Replace names that analysis or the loader created. Names you gave and imports are never "
                        "replaced."),
    }),
    ("includeLocalSymbols", {
        "title": "Import local symbols",
        "type": "boolean",
        "default": True,
        "description": "Also import local (static) symbols, such as the Static symbols of a Microsoft map.",
    }),
    ("tagKeptNames", {
        "title": "Tag kept names",
        "type": "boolean",
        "default": True,
        "description": "Tag every address whose own name was kept although the map names it differently.",
    }),
    ("demangle", {
        "title": "Demangle names",
        "type": "boolean",
        "default": True,
        "description": "Demangle mangled names with the demanglers Binary Ninja has (the raw name is kept too).",
    }),
    ("format", {
        "title": "Map format",
        "type": "string",
        "default": "auto",
        "enum": list(FORMATS),
        "enumDescriptions": ["Detect the format from the file"] + [title for _dialect, title in DIALECTS],
        "description": "The reader to use; leave it on auto unless detection picks the wrong one.",
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after an import (a preview always shows one).",
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


@dataclass(frozen=True)
class Options:
    create_functions: bool = True
    define_variables: bool = True
    replace_auto: bool = True
    include_local: bool = True
    tag_kept: bool = True
    demangle: bool = True
    format: str = "auto"
    show_report: bool = True

    @classmethod
    def from_settings(cls, bv=None) -> "Options":
        settings = bn.Settings()

        def read(name: str) -> Any:
            try:
                if not settings.contains(_key(name)):
                    return _DEFAULTS[name]
                if isinstance(_DEFAULTS[name], bool):
                    return bool(settings.get_bool(_key(name), bv))
                return str(settings.get_string(_key(name), bv))
            except Exception:  # API differences: fall back to the default
                return _DEFAULTS[name]

        chosen = read("format")
        return cls(create_functions=read("createFunctions"), define_variables=read("defineVariables"),
                   replace_auto=read("replaceAutoNames"), include_local=read("includeLocalSymbols"),
                   tag_kept=read("tagKeptNames"), demangle=read("demangle"),
                   format=chosen if chosen in FORMATS else "auto", show_report=read("showReport"))

    def plan_options(self) -> PlanOptions:
        return PlanOptions(create_functions=self.create_functions, define_variables=self.define_variables,
                           replace_auto=self.replace_auto, include_local=self.include_local,
                           tag_kept=self.tag_kept)


def _base_name(path: str) -> str:
    return str(path).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or "map"


def _display_name(path: Any) -> str:
    """The base name of ``path`` (str, bytes or path-like) as shown in messages, the report and the stored record.

    Bytes are decoded as the file system does; lone surrogates (undecodable
    bytes on Linux, unpaired UTF-16 halves on Windows) and control and format
    characters are dropped, because Binary Ninja encodes every text it is
    given as strict UTF-8.
    """
    try:
        text = os.fspath(path)
    except TypeError:
        text = str(path)
    if isinstance(text, bytes):
        try:
            text = os.fsdecode(text)
        except UnicodeDecodeError:  # Windows decodes bytes paths as strict UTF-8
            text = text.decode("utf-8", "replace")
    return plain(_base_name(text), 256) or "map"


def _view_name(bv) -> str:
    return _base_name(str(getattr(getattr(bv, "file", None), "filename", "") or "view"))


def _notify(text: str, *, level: str = "info") -> None:
    adapter.log(level, text)
    if adapter.ui_enabled():
        adapter.show_message(MENU, text, error=level == "error", warning=level == "warn")


# --------------------------------------------------------------------------- reading the file


def check_file(path: str, limit: int) -> Optional[str]:
    """Why ``path`` cannot be imported (missing, a directory, too large), or ``None`` when it can be read."""
    name = _display_name(path)
    try:
        info = os.stat(path)
    except OSError as exc:
        return f"Could not open {name}: {exc.strerror or exc}."
    if stat.S_ISDIR(info.st_mode):
        return f"{name} is a directory; choose a map or symbol file."
    if not stat.S_ISREG(info.st_mode):
        return f"{name} is not a regular file."
    if info.st_size > limit:
        return f"{name} is larger than {limit // (1024 * 1024)} MiB, the most this importer reads."
    return None


def read_file(path: str, limit: int) -> bytes:
    """At most ``limit`` bytes of ``path``; a larger file raises :class:`LimitError`."""
    problem = check_file(path, limit)
    if problem is not None:
        raise ParseError(problem)
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise LimitError(f"the file is larger than {limit // (1024 * 1024)} MiB, the most this importer reads")
    return data


# --------------------------------------------------------------------------- the import


def execute(bv, path: str, request: MappingRequest, *, dry_run: bool, options: Options, limits: Limits = Limits(),
            progress: Optional[Callable[[str], None]] = None, cancelled: Optional[Callable[[], bool]] = None,
            show: bool = True) -> Dict[str, Any]:
    """Read ``path``, plan its import into ``bv`` and apply it (unless ``dry_run`` or the mapping is untrusted).

    Raises :class:`ParseError` (and subclasses), ``OSError`` and
    :class:`AnalysisCancelled`; a cancel while applying is reported instead.
    """
    name = _display_name(path)
    data = read_file(path, limits.max_input_bytes)
    layout = adapter.layout_from_view(bv)
    plan_options = options.plan_options()
    analysis = analyze(data, layout, file_name=name, forced_format=options.format, mapping_request=request,
                       options=plan_options, limits=limits, should_cancel=cancelled, progress=progress)
    del data
    old_state = adapter.stored_state(bv)
    previous = previous_import(old_state, analysis.sha256)
    refused = not analysis.certain
    summary = adapter.apply_plan(bv, analysis, layout, plan_options, dry_run=dry_run or refused,
                                 demangle=options.demangle, progress=progress, cancelled=cancelled)
    tally = summary.tally
    notes = []
    if summary.no_platform and options.create_functions and any(item.kind == FUNCTION for item in analysis.plan.items):
        notes.append("The view has no platform: names and data variables are applied, but no functions are "
                     "created.")
        adapter.log("warn", f"{name}: the view has no platform, so no functions are created")
    if summary.demangled:
        notes.append(f"{summary.demangled} names were demangled.")
    if summary.names_store_error:
        notes.append(f"The record of the names this import applied could not be stored ({summary.names_store_error}); "
                     "a later import keeps them as user names.")
    if summary.names_untracked:
        notes.append(f"{summary.names_untracked} entries of the record of applied names (of this or earlier imports) "
                     "were dropped (the record is full, newest first); a later import keeps the names they stand for, "
                     "if still applied, as user names.")
    if summary.applied:
        notes.extend(_store_history(bv, analysis, tally, name, old_state))
    title = f"{MENU}: {name}"
    context = ReportContext(title, name, dry_run=dry_run or refused, applied=summary.applied,
                            refused=refused and not dry_run,
                            cancelled=summary.cancelled, reverted=summary.reverted, previous=previous,
                            notes=tuple(notes))
    markdown = markdown_report(analysis, tally, context)
    if show and (options.show_report or dry_run or refused):
        adapter.show_report(bv, title, markdown, plaintext_report(analysis, tally, context))
    if refused and not dry_run:
        _notify(f"{name}: nothing was changed, because no address mapping places at least half of the sampled "
                "symbols, or nearly all sampled functions, in this view. The report lists the mappings that were "
                "tried.", level="warn")
    else:
        adapter.log("info", f"{name}: {analysis.detection.title}, {len(analysis.plan.items)} addresses, "
                            f"{tally.names} names, {tally.functions} functions, {tally.variables} data variables"
                            + (" (preview)" if dry_run else ""))
    return {
        "file": name, "format": analysis.detection.dialect, "format_title": analysis.detection.title,
        "sha256": analysis.sha256, "strategy": analysis.mapping.strategy, "delta": analysis.mapping.delta,
        "fit": analysis.mapping.inside, "certain": analysis.certain, "dry_run": dry_run, "refused": refused,
        "applied": summary.applied, "cancelled": summary.cancelled, "reverted": summary.reverted,
        "symbols": len(analysis.parsed.symbols), "addresses": len(analysis.plan.items),
        "outside": analysis.plan.outside, "unresolved": analysis.plan.unresolved, "counts": dict(tally.counts),
        "names": tally.names, "functions": tally.functions, "variables": tally.variables, "tags": tally.tags,
        "errors": tally.errors, "previous_import": previous is not None, "report": markdown,
    }


def _store_history(bv, analysis, tally, name: str, old_state: Any) -> Tuple[str, ...]:
    """Add this import to the view's import history; the report notes for what went wrong (none when stored)."""
    if isinstance(old_state, adapter.UnreadableState):
        adapter.log("warn", f"{name}: the stored import history could not be read ({old_state.error}); it was kept "
                            "and this import was not added to it")
        return (f"The import history stored in this view could not be read ({old_state.error}); it was kept and "
                f"this import was not added to it.",)
    replaced = replaced_records(old_state)
    if not adapter.store_record(bv, state_record(analysis, tally, name, applied=True)):
        return ("The import history of this view could not be stored (see the log).",)
    if replaced is None:
        return ()
    adapter.log("warn", f"{name}: the stored import history could not be read (damaged, or written by another "
                        f"version of this plugin) and was replaced; {replaced} records were dropped")
    return (f"The import history stored in this view could not be read (damaged, or written by another version of "
            f"this plugin) and was replaced; {replaced} earlier records were dropped.",)


# --------------------------------------------------------------------------- tasks


def _view_key(bv) -> object:
    session = getattr(getattr(bv, "file", None), "session_id", None)
    return ("session", session) if isinstance(session, int) else ("object", id(bv))


def _acquire(bv) -> Optional[object]:
    key = _view_key(bv)
    with _RUNNING_LOCK:
        if key in _RUNNING:
            return None
        _RUNNING.add(key)
    return key


def _release(key: Optional[object]) -> None:
    if key is not None:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)


def _busy(bv) -> None:
    _notify(f"{MENU} is already running on {_view_name(bv)}. Wait for it to finish (or cancel it in the status "
            "bar) and try again.", level="warn")


def _launch(bv, task: "ImportTask") -> Optional["ImportTask"]:
    """Start ``task`` unless another task of this plugin is running on ``bv``."""
    key = _acquire(bv)
    if key is None:
        _busy(bv)
        return None
    task.guard = key
    try:
        task.start()
    except Exception:
        _release(key)
        raise
    return task


class ImportTask(bn.BackgroundTaskThread):
    """Import (or preview) one file as a cancellable background task."""

    def __init__(self, bv, path: str, request: MappingRequest = AUTO, *, dry_run: bool = False,
                 options: Optional[Options] = None, limits: Limits = Limits()) -> None:
        super().__init__(f"{MENU}: {'previewing' if dry_run else 'importing'} {_display_name(path)}", True)
        self.bv = bv
        self.path = path
        self.request = request
        self.dry_run = dry_run
        self.options = options or Options.from_settings(bv)
        self.limits = limits
        self.guard: Optional[object] = None
        self.completed = False
        self.result: Optional[Dict[str, Any]] = None

    def _progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def run(self) -> None:
        name = _display_name(self.path)
        try:
            self.result = execute(self.bv, self.path, self.request, dry_run=self.dry_run, options=self.options,
                                  limits=self.limits, progress=self._progress, cancelled=self._cancelled)
            self.completed = True
        except AnalysisCancelled:
            adapter.log("warn", f"{name}: cancelled; nothing was changed")
        except UnsupportedFormat as exc:
            _notify(f"{name}: {exc}", level="warn")
        except ParseError as exc:
            _notify(f"{name}: {exc}", level="error")
        except OSError as exc:
            _notify(f"Could not read {name}: {exc.strerror or exc}", level="error")
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, "The command failed; the details are in the log.", error=True)
        finally:
            _release(self.guard)


def run_import(bv, path: str, dry_run: bool = False, offset: Optional[int] = None,
               as_listed: bool = False) -> Dict[str, Any]:
    """Import (or with ``dry_run`` preview) ``path`` into ``bv`` synchronously, for scripts and headless use.

    ``offset`` adds a fixed offset to every address; ``as_listed`` takes the
    addresses as they are; otherwise the closest-fitting mapping is chosen and applied
    only when it fits.  Returns a summary (counts, the chosen mapping and the
    Markdown report); errors are raised.
    """
    if offset is not None and as_listed:
        raise ValueError("give either offset or as_listed, not both")
    if offset is not None and (isinstance(offset, bool) or not isinstance(offset, int)):
        raise TypeError("offset must be an int")
    request: MappingRequest = offset if offset is not None else (AS_LISTED if as_listed else AUTO)
    key = _acquire(bv)
    if key is None:
        raise RuntimeError(f"{MENU} is already running on this view")
    try:
        return execute(bv, os.fsdecode(os.fspath(path)), request, dry_run=dry_run, options=Options.from_settings(bv),
                       show=False)
    finally:
        _release(key)


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def _text(value: Any) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, (bytes, bytearray)) else str(value)


def ask_mapping() -> Optional[MappingRequest]:
    """Ask how addresses are mapped; ``None`` when the dialog is cancelled or the offset is invalid."""
    choice = bn.get_choice_input("How should the addresses in the file be placed in this view?", MENU,
                                 list(MAPPING_CHOICES))
    if choice is None:
        return None
    if choice == 0:
        return AUTO
    if choice == 1:
        return AS_LISTED
    text = bn.get_text_line_input("Offset to add to every address (hexadecimal, for example 0x1000 or -0x1000):",
                                  MENU)
    if text is None:
        return None
    try:
        return parse_offset(_text(text))
    except ParseError as exc:
        _notify(f"{exc}. Nothing was imported.", level="error")
        return None


def _start(bv, dry_run: bool) -> Optional[ImportTask]:
    prompt = "Preview a map or symbol file" if dry_run else "Import a map or symbol file"
    chosen = bn.get_open_filename_input(prompt, FILE_FILTER)
    if not chosen:
        return None
    path = os.fsdecode(chosen) if isinstance(chosen, bytes) else str(chosen)
    request = ask_mapping()
    if request is None:
        return None
    problem = check_file(path, Limits().max_input_bytes)
    if problem is not None:
        _notify(problem, level="error")
        return None
    return _launch(bv, ImportTask(bv, path, request, dry_run=dry_run))


def import_command(bv) -> Optional[ImportTask]:
    """Command: choose a file and a mapping, then import it (one undo step) and show the report."""
    return _start(bv, dry_run=False)


def preview_command(bv) -> Optional[ImportTask]:
    """Command: choose a file and a mapping, then show what an import would do without changing the view."""
    return _start(bv, dry_run=True)


def _has_view(bv) -> bool:
    return bv is not None


COMMANDS = (
    ("register", "Import Map or Symbol File...", "Import a linker map or text symbol list into this view",
     import_command, _has_view),
    ("register", "Preview Map or Symbol File (No Changes)...",
     "Show what importing a linker map or symbol list would change, without changing the view",
     preview_command, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:  # the commands work with the defaults; do not lose them over a settings problem
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
