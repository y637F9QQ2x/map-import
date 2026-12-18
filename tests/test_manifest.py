"""plugin.json must satisfy the Binary Ninja extension-repository rules; the repository files must match them."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
SERVER_VERSION_RE = re.compile(r"^v?(\d+)([.-](\d+))?([.-](\d+))?$")
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""
#: Claims of superiority that the README and the long description must not make.
BOASTS = re.compile(r"\b(?:the first|the only|best|better than|faster|superior|state[- ]of[- ]the[- ]art)\b", re.I)


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


@pytest.fixture(scope="module")
def readme():
    return (ROOT / "README.md").read_text(encoding="utf-8")


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= VALID_TYPES
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(v == "Install via the Extension Manager (Plugins > Manage Extensions)."
               for v in manifest["installinstructions"].values())
    assert manifest["dependencies"] == {}
    long = manifest["longdescription"]
    assert "## Features" in long and "## Usage" in long and "Plugins > Symbol Map Import" in long
    assert "Settings > Symbol Map Import" in long and len(long) < 4000
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto"


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "Symbol Map Import" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    assert manifest["description"] == "Import linker maps and text symbol lists"
    assert 0 < len(manifest["description"]) <= 50 and "\n" not in manifest["description"]


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.match(version) and SERVER_VERSION_RE.match(version) and len(version) <= 16
    assert version == "1.0.1"
    from map_import import __version__

    assert __version__ == version


def test_license(manifest):
    license_file = (ROOT / "LICENSE").read_bytes()
    assert b"\r" not in license_file and license_file.decode("utf-8") == MIT_TEXT
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_manifest_formatting(manifest):
    """UTF-8 without BOM, 2-space indent, non-ASCII kept, one trailing newline: exactly what the writer produces."""
    expected = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    assert (ROOT / "plugin.json").read_bytes() == expected


def test_longdescription_names_every_format_and_command(manifest):
    from map_import import plugin
    from map_import.core.detect import DIALECTS

    long = manifest["longdescription"]
    for _method, name, *_rest in plugin.COMMANDS:
        assert name in long, name
    for needle in ("Microsoft LINK /MAP", "GNU ld", "LLVM lld", "armlink", "IAR", "TI", "splat", "decomp-toolkit",
                   "nm", "Project64", "ImportSymbolsScript", "Delphinja", "x64dbgbinja", "one undo step"):
        assert needle in long, needle
    assert len(DIALECTS) == 9


def test_repository_files():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", ".gitattributes",
                 "pyproject.toml", ".github/workflows/ci.yml", ".github/workflows/release.yml", ".github/PROVENANCE.md",
                 "tests/fake_binaryninja/PROVENANCE.md"):
        assert (ROOT / name).is_file(), name
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage",
            "htmlcov/"} <= set(gitignore)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert pyproject.splitlines()[0] == ("# Symbol Map Import is a Binary Ninja plugin, not an installable Python "
                                         "distribution.")
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject
    for line in ('source = ["map_import/core"]', "branch = true", 'include = ["map_import/core/*"]',
                 "fail_under = 90", "show_missing = true"):
        assert line in pyproject, line
    assert "[project]" not in pyproject
    assert (ROOT / "map_import" / "__init__.py").is_file() and (ROOT / "map_import" / "core" / "__init__.py").is_file()
    assert not (ROOT / "tests" / "data").exists()


def test_workflows():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python -m coverage run -m pytest tests/" in ci and "python -m coverage report" in ci
    for version in ("3.10", "3.11", "3.12", "3.13"):
        assert f'"{version}"' in ci, version
    assert "os: [ubuntu-latest, windows-latest]" in ci and "fail-fast: false" in ci
    assert "macos" not in ci
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "uses: Vector35/plugin_actions@v1" in release and "workflow_dispatch:" in release


def test_declined_formats_are_described_as_the_code_declines_them(manifest, readme):
    """Only Delphi, CodeWarrior and x64dbg files get a pointer to another tool; Open Watcom maps are just declined."""
    from map_import.core.detect import WATCOM_POINTER

    assert "is read by" not in WATCOM_POINTER and "Open Watcom maps are recognized and declined" in \
        manifest["longdescription"]
    assert "x64dbgbinja); Open Watcom" in manifest["longdescription"]
    assert "databases (x64dbgbinja). Open Watcom maps are recognized and declined." in " ".join(readme.split())


def test_readme_documents_commands_settings_and_test_variables(readme):
    from map_import import plugin

    for _method, name, *_rest in plugin.COMMANDS:
        assert f"Plugins > {plugin.MENU} > {name}" in readme, name
    for key, properties in plugin.SETTINGS:
        assert f"`map_import.{key}`" in readme and properties["title"] in readme, key
    for dialect in plugin.FORMATS:
        assert f"`{dialect}`" in readme, dialect
    variables = set()
    for path in sorted((ROOT / "tests").glob("*.py")):
        variables |= set(re.findall(r"""os\.environ(?:\.get\(|\[)\s*["']([A-Z][A-Z0-9_]*)["']""",
                                    path.read_text(encoding="utf-8")))
    variables.discard("LOCALAPPDATA")  # where Binary Ninja is looked for, not a switch
    assert {"BN_PYTHON_API", "MAP_IMPORT_SAMPLES", "MAP_IMPORT_TOOLCHAIN", "MAP_IMPORT_PERF"} <= variables
    for variable in sorted(variables):
        assert f"| `{variable}` |" in readme, variable
    assert 'bv.query_metadata("map_import.state")' in readme and "run_import(" in readme
    for heading in ("## Installation", "## Usage", "## Settings", "## Limitations", "## Prior art", "## Development",
                    "## License"):
        assert f"\n{heading}\n" in readme, heading


def test_cpu_time_budgets_are_described_as_the_tests_gate_them(readme):
    """Every CPU-time bound is opt-in (MAP_IMPORT_PERF=1), and the README says so instead of promising time bounds."""
    text = " ".join(readme.split())
    assert "under time and memory bounds" not in text
    assert "asserted only with `MAP_IMPORT_PERF=1`" in text
    assert "| `MAP_IMPORT_PERF` | `1`: also asserts the CPU-time budgets of the fuzz and scale tests" in text
    for name in ("test_core_fuzz.py", "test_core_scale.py", "test_real_samples.py"):
        source = (ROOT / "tests" / name).read_text(encoding="utf-8")
        assert 'PERF = os.environ.get("MAP_IMPORT_PERF") == "1"' in source, name
        assert "bool(os.environ" not in source, name
        assert "within bounded time" not in source and "bounds its CPU time" not in source, name


def test_prior_art_is_credited_humbly(manifest, readme):
    prior = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    for text in ("Delphinja", "psifertex (Jordan Wiens)", "GameCube symbol map loader", "x64dbgbinja",
                 "No code from these projects is used", "not affiliated with or endorsed by", "with thanks"):
        assert text in prior, text
    for text in (readme, manifest["longdescription"]):
        assert not BOASTS.search(text), BOASTS.search(text)
        for word in ("worse", "inferior", "broken", "abandoned", "outdated", "dead project"):
            assert word not in text.lower(), word
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n") and "Matsumoto" not in readme
