"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

from __future__ import annotations

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
MENU = "Symbol Map Import"
EXPECTED_COMMANDS = {
    f"{MENU}\\Import Map or Symbol File...": "view",
    f"{MENU}\\Preview Map or Symbol File (No Changes)...": "view",
}
EXPECTED_SETTINGS = {f"map_import.{name}" for name in ("createFunctions", "defineVariables", "replaceAutoNames",
                                                       "includeLocalSymbols", "tagKeptNames", "demangle", "format",
                                                       "showReport")}


def load_entry_point(name=None):
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_and_settings_registered_under_a_random_package_name(unload):
    name = load_entry_point()
    unload.append(name)
    registered = {c["name"]: c["kind"] for c in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert all(callable(c["action"]) and callable(c["is_valid"]) and c["description"]
               for c in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.map_import.plugin"]
    assert sys.modules[f"{name}.map_import.bn_adapter"] is plugin.adapter
    assert f"{name}.map_import.core.importer" in sys.modules  # relative imports resolved inside the package
    assert set(bn.Settings().keys()) == EXPECTED_SETTINGS
    assert bn.Settings._groups == {"map_import": MENU}


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.map_import.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)
    assert plugin._REGISTERED is True


def test_settings_failures_do_not_lose_the_commands(unload, monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_group", lambda self, group, title: 1 / 0)
    name = load_entry_point()
    unload.append(name)
    assert {c["name"] for c in bn.PluginCommand.registered} == set(EXPECTED_COMMANDS)
    assert any("settings could not be registered" in t for _l, t, _g in bn.LOG)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.map_import.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    # Inside Binary Ninja a broken plugin module must show up in the log, not silently drop the commands.
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.map_import.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # pytest (--import-mode=importlib) may import the repository's __init__.py as a top-level module
    # without a parent package, so the relative import cannot work there.
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload, tmp_path, monkeypatch):
    name = load_entry_point()
    unload.append(name)
    commands = {c["name"]: c for c in bn.PluginCommand.registered}
    preview = commands[f"{MENU}\\Preview Map or Symbol File (No Changes)..."]
    view = bn.BinaryView(start=0x1000, length=0x1000)
    assert preview["is_valid"](view) is True and preview["is_valid"](None) is False
    path = tmp_path / "list.txt"
    path.write_bytes(b"1100 alpha\n1200 beta\n")
    bn.queue_response("get_open_filename_input", str(path))
    bn.queue_response("get_choice_input", 0)
    task = preview["action"](view)
    assert task.completed and "Preview only" in bn.REPORTS[-1][2]
    importer = commands[f"{MENU}\\Import Map or Symbol File..."]
    monkeypatch.setattr(bn, "get_open_filename_input", lambda prompt, ext="": 1 / 0)
    assert importer["action"](view) is None  # a failing action is logged, not raised
    assert any("import_command failed" in t for level, t, _g in bn.LOG if level == "error")
