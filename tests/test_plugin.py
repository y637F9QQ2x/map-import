from __future__ import annotations

import os

import binaryninja as bn
import pytest

from map_import import plugin
from map_import.core.errors import LimitError, ParseError
from map_import.core.importer import AS_LISTED, AUTO
from map_import.core.text import Limits

import bnviews as V
import mapfixtures as F


@pytest.fixture(autouse=True)
def _settings():
    plugin._register_settings()
    plugin._RUNNING.clear()
    yield
    plugin._RUNNING.clear()


@pytest.fixture
def write(tmp_path):
    def make(data: bytes, name: str = "app.map") -> str:
        path = tmp_path / name
        path.write_bytes(data)
        return str(path)
    return make


def answer(path, choice=0, offset=None):
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_choice_input", choice)
    if offset is not None:
        bn.queue_response("get_text_line_input", offset)


def errors():
    return [text for level, text, _logger in bn.LOG if level == "error"]


# --------------------------------------------------------------------------- settings


def test_options_from_settings(monkeypatch):
    assert plugin.Options.from_settings() == plugin.Options()
    settings = bn.Settings()
    settings.set_bool("map_import.createFunctions", False)
    settings.set_bool("map_import.replaceAutoNames", False)
    settings.set_string("map_import.format", "gnu-ld")
    options = plugin.Options.from_settings()
    assert not options.create_functions and not options.replace_auto and options.format == "gnu-ld"
    plan = options.plan_options()
    assert not plan.create_functions and not plan.replace_auto and plan.include_local and plan.tag_kept
    settings.set_string("map_import.format", "cobol")
    assert plugin.Options.from_settings().format == "auto"
    bn.Settings.reset()
    assert plugin.Options.from_settings() == plugin.Options()
    plugin._register_settings()
    monkeypatch.setattr(bn.Settings, "get_bool", lambda self, key, resource=None: 1 / 0)
    assert plugin.Options.from_settings() == plugin.Options()


def test_settings_are_complete_and_registration_failures_logged(monkeypatch):
    assert len(plugin.SETTINGS) == 8 and plugin.FORMATS[0] == "auto"
    for name, props in plugin.SETTINGS:
        assert bn.Settings().contains(f"map_import.{name}") and props["title"] and props["description"]
    bn.Settings.reset()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert sum("could not be registered" in t for _l, t, _g in bn.LOG) == len(plugin.SETTINGS)


# --------------------------------------------------------------------------- commands


def test_import_command(write):
    view = V.pe_x64(V.PE_REBASED)
    answer(write(F.msvc_map()))
    task = plugin.import_command(view)
    assert task.completed and task.result["applied"] and task.result["strategy"] == "preferred-base"
    assert view.get_symbol_at(V.PE_REBASED + 0x1140).name == "main"
    _view, title, markdown, plaintext = bn.REPORTS[-1]
    assert title == "Symbol Map Import: app.map" and "Imported 10 addresses" in markdown and plaintext
    assert view.query_metadata("map_import.state")["imports"][0]["file"] == "app.map"
    prompts = [p[0] for p in bn.PROMPTS]
    assert prompts == ["get_open_filename_input", "get_choice_input"]
    assert bn.PROMPTS[0][1][1] == plugin.FILE_FILTER and bn.PROMPTS[1][1][2] == list(plugin.MAPPING_CHOICES)
    assert task.progress_history[0].startswith("Symbol Map Import: importing app.map")
    assert any(text.startswith("Symbol Map Import: Reading the Microsoft LINK /MAP") for text in task.progress_history)
    assert not plugin._RUNNING


def test_preview_command_changes_nothing(write):
    view = V.pe_x64()
    answer(write(F.msvc_map()), choice=1)
    task = plugin.preview_command(view)
    assert task.completed and task.result["dry_run"] and not task.result["applied"]
    assert view.mutations == [] and "Preview only: nothing was changed." in bn.REPORTS[-1][2]
    with pytest.raises(KeyError):
        view.query_metadata("map_import.state")


def test_offset_choice(write):
    view = V.pe_x64(V.PE_REBASED)
    answer(write(F.msvc_map()), choice=2, offset=" 0x7ff4d2340000 ")
    task = plugin.import_command(view)
    assert task.result["strategy"] == "manual" and task.result["applied"]
    assert bn.PROMPTS[-1][0] == "get_text_line_input"


def test_invalid_or_cancelled_offsets_start_nothing(write):
    view = V.pe_x64()
    path = write(F.msvc_map())
    bn.STATE["ui"] = True
    answer(path, choice=2, offset="12 34")
    assert plugin.import_command(view) is None
    assert "not a hexadecimal offset" in bn.MESSAGES[-1][1] and "Nothing was imported" in bn.MESSAGES[-1][1]
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_choice_input", 2)
    assert plugin.import_command(view) is None  # the offset dialog was cancelled
    assert view.mutations == [] and not bn.REPORTS


def test_cancelled_dialogs_start_nothing(write):
    view = V.pe_x64()
    assert plugin.import_command(view) is None
    bn.queue_response("get_open_filename_input", write(F.msvc_map()))
    assert plugin.preview_command(view) is None  # the mapping dialog was cancelled
    assert view.mutations == [] and not bn.REPORTS


def test_bytes_paths_are_accepted(write):
    view = V.pe_x64()
    answer(os.fsencode(write(F.msvc_map())))
    assert plugin.import_command(view).completed


def test_run_import_names_a_bytes_path_by_its_decoded_base_name(write):
    view = V.pe_x64()
    result = plugin.run_import(view, os.fsencode(write(F.msvc_map(), "fw.map")))
    assert result["file"] == "fw.map" and result["applied"]
    assert result["report"].startswith("# Symbol Map Import: fw.map")
    assert view.query_metadata("map_import.state")["imports"][0]["file"] == "fw.map"
    assert plugin._display_name(b"/maps/fw\xff.map") in ("fw\ufffd.map", "fw.map")  # Windows: strict UTF-8
    assert plugin._display_name(b"") == "map" and plugin._display_name(12) == "12"


def test_names_binary_ninja_cannot_encode_are_cleaned(monkeypatch, tmp_path):
    """A base name with a lone surrogate (undecodable bytes on Linux, an unpaired UTF-16 half on Windows): Binary
    Ninja encodes every text as strict UTF-8, so the name in logs, titles, the report and the record is cleaned."""
    for level in ("debug", "info", "warn", "error"):
        def strict(text, *args, _real=getattr(bn, f"log_{level}")):
            text.encode("utf-8")  # as Binary Ninja's cstr() does
            return _real(text, *args)
        monkeypatch.setattr(bn, f"log_{level}", strict)
    data = F.msvc_map()
    monkeypatch.setattr(plugin, "read_file", lambda path, limit: data)
    path = str(tmp_path / "Steuerger\udce4t.map")
    view = V.pe_x64()
    result = plugin.run_import(view, path)
    assert result["applied"] and result["file"] == "Steuergert.map"
    assert view.query_metadata("map_import.state")["imports"][0]["file"] == "Steuergert.map"
    task = plugin.ImportTask(view, path, dry_run=True)
    task.progress.encode("utf-8")
    task.start()
    assert task.completed and task.result["file"] == "Steuergert.map"
    assert all(text.encode("utf-8") for _level, text, _logger in bn.LOG)


def test_uncertain_automatic_mapping_changes_nothing(write):
    view = V.pe_x64()
    bn.STATE["ui"] = True
    answer(write(F.list_address_name(), "n64.txt"))
    task = plugin.import_command(view)
    assert task.completed and task.result["refused"] and not task.result["applied"] and view.mutations == []
    assert "nothing was changed, because no address mapping" in bn.MESSAGES[-1][1]
    assert "## Address mappings tried" in bn.REPORTS[-1][2] and "## Planned changes" in bn.REPORTS[-1][2]


def test_declined_formats_show_the_pointer(write):
    view = V.pe_x64()
    bn.STATE["ui"] = True
    answer(write(F.DELPHI))
    task = plugin.import_command(view)
    assert not task.completed
    title, text, _buttons, icon = bn.MESSAGES[-1]
    assert title == "Symbol Map Import" and "Delphinja" in text and icon == bn.MessageBoxIcon.WarningIcon


def test_unreadable_maps_show_an_error(write):
    view = V.pe_x64()
    bn.STATE["ui"] = True
    answer(write(b"what is this\n"))
    assert not plugin.import_command(view).completed
    assert "not a map or symbol list" in bn.MESSAGES[-1][1] and bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon


def test_missing_directories_and_oversized_files(write, tmp_path, monkeypatch):
    view = V.pe_x64()
    bn.STATE["ui"] = True
    answer(str(tmp_path / "missing.map"))
    assert plugin.import_command(view) is None and "Could not open missing.map" in bn.MESSAGES[-1][1]
    answer(str(tmp_path))
    assert plugin.import_command(view) is None and "is a directory" in bn.MESSAGES[-1][1]
    path = write(F.msvc_map())
    assert "larger than 0 MiB" in plugin.check_file(path, 10) and plugin.check_file(path, 1 << 20) is None
    with pytest.raises(LimitError):
        monkeypatch.setattr(plugin, "check_file", lambda p, limit: None)
        plugin.read_file(path, 10)
    with pytest.raises(ParseError, match="Could not open"):
        monkeypatch.undo()
        plugin.read_file(str(tmp_path / "nope"), 10)


def test_special_files_are_refused(monkeypatch, write):
    path = write(b"x")
    real = os.stat

    class Fifo:
        st_mode = 0o010644
        st_size = 0

    monkeypatch.setattr(plugin.os, "stat", lambda p: Fifo() if p == path else real(p))
    assert "is not a regular file" in plugin.check_file(path, 100)


def test_show_report_setting(write):
    bn.Settings().set_bool("map_import.showReport", False)
    view = V.pe_x64()
    answer(write(F.msvc_map()))
    assert plugin.import_command(view).completed and not bn.REPORTS
    answer(write(F.msvc_map()), choice=1)
    assert plugin.preview_command(V.pe_x64()).completed and len(bn.REPORTS) == 1


def test_busy_guard(write):
    view = V.pe_x64()
    bn.STATE["ui"] = True
    plugin._RUNNING.add(plugin._view_key(view))
    answer(write(F.msvc_map()))
    assert plugin.import_command(view) is None and "already running" in bn.MESSAGES[-1][1]
    with pytest.raises(RuntimeError, match="already running"):
        plugin.run_import(view, write(F.msvc_map()))
    plugin._RUNNING.clear()

    class NoSession:
        file = None

    assert plugin._view_key(NoSession())[0] == "object"


def test_start_failure_releases_the_guard(monkeypatch, write):
    view = V.pe_x64()
    monkeypatch.setattr(plugin.ImportTask, "start", lambda self: 1 / 0)
    answer(write(F.msvc_map()))
    with pytest.raises(ZeroDivisionError):
        plugin.import_command(view)
    assert not plugin._RUNNING


def test_task_error_paths(monkeypatch, write):
    view = V.pe_x64()
    bn.STATE["ui"] = True
    path = write(F.msvc_map())
    task = plugin.ImportTask(view, path)
    task.cancelled = True
    task.start()
    assert not task.completed and any("cancelled; nothing was changed" in t for _l, t, _g in bn.LOG)
    monkeypatch.setattr(plugin, "read_file", lambda p, limit: (_ for _ in ()).throw(PermissionError(13, "denied")))
    plugin.ImportTask(view, path).start()
    assert "Could not read app.map: denied" in bn.MESSAGES[-1][1]
    monkeypatch.setattr(plugin, "read_file", lambda p, limit: 1 / 0)
    plugin.ImportTask(view, path).start()
    assert any("ImportTask failed" in t for t in errors()) and "details are in the log" in bn.MESSAGES[-1][1]
    bn.STATE["ui"] = False
    plugin.ImportTask(view, path).start()
    assert not plugin._RUNNING


def test_cancel_while_applying_is_reported(monkeypatch, write):
    view = V.pe_x64()
    path = write(F.msvc_map())
    task = plugin.ImportTask(view, path, AUTO)
    monkeypatch.setattr(task, "_cancelled", lambda: view.open_undo is not None)  # cancel once writing started
    task.start()
    assert task.completed and task.result["cancelled"] and task.result["reverted"] and not task.result["applied"]
    assert "every change of this run was undone" in bn.REPORTS[-1][2] and view.get_symbol_at(0x140001140) is None
    with pytest.raises(KeyError):
        view.query_metadata("map_import.state")


def test_platformless_views_get_a_note(write):
    view = V.pe_x64(platform=False)
    answer(write(F.msvc_map()))
    plugin.import_command(view)
    assert "The view has no platform" in bn.REPORTS[-1][2]
    assert any("no functions are created" in t for level, t, _g in bn.LOG if level == "warn")


def test_demangled_count_note(write):
    bn.DEMANGLED["?foo@@YAHH@Z"] = "foo"
    data = F.msvc_map(extra_publics=[" 0001:00000100       ?foo@@YAHH@Z               0000000140001100 f   main.obj"])
    answer(write(data))
    plugin.import_command(V.pe_x64())
    assert "1 names were demangled." in bn.REPORTS[-1][2]


def test_reimport_is_idempotent_and_noted(write):
    view = V.pe_x64()
    path = write(F.msvc_map())
    first = plugin.run_import(view, path)
    second = plugin.run_import(view, path)
    assert first["counts"]["name"] == 10 and second["counts"]["unchanged"] == 10 and second["names"] == 0
    assert second["previous_import"] and "imported into this view before" in second["report"]
    assert len(view.query_metadata("map_import.state")["imports"]) == 2


def test_reimport_with_a_kept_user_name_adds_no_second_tag(write):
    view = V.pe_x64()
    view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, V.PE_PREFERRED + 0x1140, "my_main"))
    path = write(F.msvc_map())
    first = plugin.run_import(view, path)
    second = plugin.run_import(view, path)
    assert first["tags"] == 1 and second["tags"] == 0 and second["names"] == 0
    assert second["counts"]["kept-user"] == 1 and second["counts"]["unchanged"] == 9
    assert len(view.get_tags_at(V.PE_PREFERRED + 0x1140)) == 1


def test_an_updated_map_replaces_the_names_an_earlier_import_applied(write):
    view = V.pe_x64()
    plugin.run_import(view, write(F.msvc_map(), "v1.map"))
    newer = F.with_names(F.TABLE[:1], name="main_v2") + F.TABLE[1:]
    second = plugin.run_import(view, write(F.msvc_map(newer), "v2.map"))
    assert second["counts"]["rename-import"] == 1 and second["names"] == 1 and second["counts"]["kept-user"] == 0
    assert "| Names from an earlier import replaced | 1 |" in second["report"]
    assert view.get_symbol_at(V.PE_PREFERRED + 0x1140).name == "main_v2"
    assert view.query_metadata("map_import.state")["imports"][-1]["counts"]["rename-import"] == 1


def test_run_import_headless(write):
    path = write(F.msvc_map())
    rebased = V.pe_x64(V.PE_REBASED)
    preview = plugin.run_import(rebased, path, dry_run=True)
    assert preview["dry_run"] and not preview["applied"] and rebased.mutations == [] and not bn.REPORTS
    listed = plugin.run_import(rebased, path, as_listed=True)
    assert listed["strategy"] == "none" and listed["addresses"] == 0 and listed["outside"] == 10
    manual = plugin.run_import(rebased, path, offset=V.PE_REBASED - V.PE_PREFERRED)
    assert manual["strategy"] == "manual" and manual["names"] == 10 and manual["format"] == "msvc"
    assert set(manual) >= {"file", "sha256", "fit", "certain", "counts", "functions", "variables", "tags", "errors",
                           "report", "unresolved", "format_title", "symbols"}
    with pytest.raises(ValueError):
        plugin.run_import(rebased, path, offset=1, as_listed=True)
    with pytest.raises(TypeError):
        plugin.run_import(rebased, path, offset=True)
    with pytest.raises(ParseError):
        plugin.run_import(rebased, write(b"nothing to see\n", "bad.map"))
    assert not plugin._RUNNING


def test_ask_mapping_reads_bytes_from_the_text_dialog():
    bn.queue_response("get_choice_input", 2)
    bn.queue_response("get_text_line_input", b"-0x10")
    assert plugin.ask_mapping() == -0x10
    bn.queue_response("get_choice_input", 1)
    assert plugin.ask_mapping() == AS_LISTED
    bn.queue_response("get_choice_input", 0)
    assert plugin.ask_mapping() == AUTO


def test_is_valid_and_wrappers():
    for _method, _name, _description, _action, check in plugin.COMMANDS:
        assert check(V.pe_x64()) is True and check(None) is False
    assert plugin._safe_check(lambda bv: 1 / 0)(None) is False
    bn.STATE["ui"] = True
    assert plugin._safe(lambda bv: 1 / 0)(None) is None
    assert any("failed: division by zero" in t for t in errors()) and bn.MESSAGES


def test_limits_default_is_the_documented_cap():
    assert Limits().max_input_bytes == 256 * 1024 * 1024
