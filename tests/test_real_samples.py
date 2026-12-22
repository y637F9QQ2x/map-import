"""Opt-in checks against real tool chains, real map files and large synthetic maps (all skipped by default).

* ``MAP_IMPORT_TOOLCHAIN=1`` builds a small C program with every tool chain
  found on ``PATH`` (gcc with GNU ld, with and without per-symbol sections,
  clang with lld for the host and for Thumb, arm-none-eabi-gcc, MSVC
  ``cl``/``link``, clang with lld-link ``/lldmap`` for Windows and the
  mingw-w64 gcc), reads the map the linker wrote and compares every global
  symbol of the program with ``nm -S`` (MSVC, lld-link and mingw-w64: with
  the program's known names): address, kind, size and the Thumb flag.
* ``MAP_IMPORT_SAMPLES=<dir>`` reads every file in ``<dir>`` that has a
  ``<name>.expect.json`` sidecar (``{"format": "gnu-ld", "symbols": 120,
  "contains": [["main", "0x401136", "function"]]}``) and checks the format,
  the minimum symbol count and the listed symbols.
* ``MAP_IMPORT_PERF=1`` parses and plans a synthetic GNU ld map with
  2,000,000 symbols and a Microsoft map with 1,000,000 lines within CPU-time
  and memory bounds (and turns on the CPU-time budgets of the fuzz and
  scale tests).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import tracemalloc
from pathlib import Path

import pytest

from map_import.core.detect import detect
from map_import.core.importer import analyze
from map_import.core.model import DATA, FUNCTION
from map_import.core.rebase import Region, ViewLayout
from map_import.core.text import head_lines, sniff_encoding

import mapfixtures as F

TOOLCHAIN = os.environ.get("MAP_IMPORT_TOOLCHAIN") == "1"
SAMPLES = os.environ.get("MAP_IMPORT_SAMPLES", "")
PERF = os.environ.get("MAP_IMPORT_PERF") == "1"

PROGRAM = r"""
int counter = 7;
static int hidden_counter = 3;
const char banner[32] = "symbol map import test program";
unsigned char zeroed[256];

__attribute__((noinline)) int compute_something(int value) { return value * 3 + counter + hidden_counter; }
__attribute__((noinline)) int helper_function(int value) { return compute_something(value) ^ banner[value & 31]; }
int main(void) { zeroed[1] = (unsigned char)helper_function(counter); return zeroed[1]; }
"""
ARM_PROGRAM = PROGRAM.replace("int main(void)", "int entry_point(void)")
NAMES = {"counter": DATA, "banner": DATA, "zeroed": DATA, "compute_something": FUNCTION,
         "helper_function": FUNCTION}
MSVC_PROGRAM = PROGRAM.replace("__attribute__((noinline)) ", "__declspec(noinline) ")


def _run(command, cwd):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, (command, result.stdout, result.stderr)
    return result.stdout


def _nm(tool, binary, cwd):
    """``name -> (address, letter, size or None)`` of the defined symbols ``nm -S`` lists."""
    found = {}
    for line in _run([tool, "-S", "--defined-only", binary], cwd).splitlines():
        parts = line.split()
        if len(parts) == 4:
            found[parts[3]] = (int(parts[0], 16), parts[2], int(parts[1], 16))
        elif len(parts) == 3:
            found[parts[2]] = (int(parts[0], 16), parts[1], None)
    return found


def _parse(path):
    data = Path(path).read_bytes()
    layout = ViewLayout.build(0, 1 << 63, 0, 8, False, [Region(0, 1 << 63, x=True, w=True)])
    return analyze(data, layout)


def _compare(map_path, symbols, *, thumb=False):
    analysis = _parse(map_path)
    by_name = {s.name: s for s in analysis.parsed.symbols}
    for name, kind in NAMES.items():
        address, letter, size = symbols[name]
        assert name in by_name, (name, analysis.detection.dialect)
        parsed = by_name[name]
        expected = address & ~1 if thumb and kind == FUNCTION else address
        assert parsed.address == expected, (name, hex(parsed.address), hex(expected))
        assert parsed.kind == kind, (name, parsed.kind)
        assert letter.upper() in ("T", "D", "B", "R"), (name, letter)
        if parsed.size is not None and size is not None:
            assert parsed.size == size, (name, parsed.size, size)
    return analysis


toolchain = pytest.mark.skipif(not TOOLCHAIN, reason="set MAP_IMPORT_TOOLCHAIN=1 to build test programs")


@toolchain
@pytest.mark.parametrize("compiler, linker_flag, expected", [("gcc", "", "gnu-ld"), ("clang", "-fuse-ld=lld", "lld")])
def test_host_toolchains(tmp_path, compiler, linker_flag, expected):
    tool = shutil.which(compiler)
    nm = shutil.which("nm") or shutil.which("llvm-nm")
    if tool is None or nm is None or (linker_flag and shutil.which("ld.lld") is None):
        pytest.skip(f"{compiler} (with nm{' and ld.lld' if linker_flag else ''}) is not on PATH")
    (tmp_path / "prog.c").write_text(PROGRAM, encoding="utf-8")
    command = [tool, "-O1", "-ffunction-sections", "-fdata-sections", "-o", "prog", "prog.c", "-Wl,-Map=prog.map"]
    if linker_flag:
        command.insert(1, linker_flag)
    _run(command, tmp_path)
    analysis = _compare(tmp_path / "prog.map", _nm(nm, "prog", tmp_path))
    assert analysis.detection.dialect == expected


@toolchain
def test_gcc_without_per_symbol_sections(tmp_path):
    """Without -fdata-sections an object's .data holds counter and the static after it: no size, not 8 bytes."""
    tool = shutil.which("gcc")
    nm = shutil.which("nm")
    if tool is None or nm is None:
        pytest.skip("gcc (with nm) is not on PATH")
    # bump() keeps hidden_counter in .data; defined before counter, GCC emits it after counter in the same input
    # section, so the section starts at counter but is 8 bytes long.
    source = PROGRAM.replace("int counter = 7;\nstatic int hidden_counter = 3;\n",
                             "static int hidden_counter = 3;\nint counter = 7;\n")
    assert source != PROGRAM
    (tmp_path / "prog.c").write_text(source + "int bump(void) { return ++hidden_counter; }\n", encoding="utf-8")
    _run([tool, "-O1", "-o", "prog", "prog.c", "-Wl,-Map=prog.map"], tmp_path)
    analysis = _compare(tmp_path / "prog.map", _nm(nm, "prog", tmp_path))
    assert analysis.detection.dialect == "gnu-ld"
    assert {s.name: s.size for s in analysis.parsed.symbols}["counter"] is None


@toolchain
def test_clang_lld_thumb(tmp_path):
    """lld prints Thumb functions at odd addresses; on a Thumb-capable view they become Thumb functions."""
    clang = shutil.which("clang")
    nm = shutil.which("llvm-nm") or shutil.which("nm")
    if clang is None or nm is None or shutil.which("ld.lld") is None:
        pytest.skip("clang, ld.lld and nm are not on PATH")
    (tmp_path / "prog.c").write_text(ARM_PROGRAM, encoding="utf-8")
    _run([clang, "--target=thumbv7m-none-eabi", "-mcpu=cortex-m3", "-O1", "-nostdlib", "-ffreestanding",
          "-ffunction-sections", "-fdata-sections", "-fuse-ld=lld", "-Wl,-e,entry_point", "-Wl,-Map=prog.map",
          "-o", "prog.elf", "prog.c"], tmp_path)
    symbols = _nm(nm, "prog.elf", tmp_path)
    layout = ViewLayout.build(0, 1 << 32, 0, 4, True, [Region(0, 1 << 32, x=True)])
    analysis = analyze((tmp_path / "prog.map").read_bytes(), layout)
    assert analysis.detection.dialect == "lld"
    items = {p.name: p for p in analysis.plan.items}
    for name, kind in NAMES.items():
        address, _letter, _size = symbols[name]
        if kind == FUNCTION:
            assert address & 1 and items[name].thumb and items[name].address == address & ~1, name
        else:
            assert items[name].address == address and not items[name].thumb, name


@toolchain
def test_arm_none_eabi(tmp_path):
    tool = shutil.which("arm-none-eabi-gcc")
    nm = shutil.which("arm-none-eabi-nm")
    if tool is None or nm is None:
        pytest.skip("arm-none-eabi-gcc is not on PATH")
    (tmp_path / "prog.c").write_text(ARM_PROGRAM, encoding="utf-8")
    _run([tool, "-O1", "-mcpu=cortex-m4", "-mthumb", "-nostdlib", "-ffunction-sections", "-fdata-sections",
          "-Wl,-e,entry_point", "-Wl,-Map=prog.map", "-o", "prog.elf", "prog.c"], tmp_path)
    analysis = _compare(tmp_path / "prog.map", _nm(nm, "prog.elf", tmp_path), thumb=True)
    assert analysis.detection.dialect == "gnu-ld"


@toolchain
def test_msvc(tmp_path):
    cl, link = shutil.which("cl"), shutil.which("link")
    if cl is None or link is None or "Microsoft" not in subprocess.run([link], capture_output=True, text=True).stdout:
        pytest.skip("MSVC cl and link are not on PATH")
    (tmp_path / "prog.c").write_text(MSVC_PROGRAM, encoding="utf-8")
    _run([cl, "/nologo", "/O1", "/c", "prog.c"], tmp_path)
    _run([link, "/nologo", "/MAP", "/OUT:prog.exe", "prog.obj"], tmp_path)
    analysis = _parse(tmp_path / "prog.map")
    assert analysis.detection.dialect == "msvc" and analysis.parsed.preferred_base
    by_name = {s.name: s for s in analysis.parsed.symbols}
    for name, kind in NAMES.items():
        symbol = by_name.get(name) or by_name.get("_" + name)
        assert symbol is not None and symbol.kind == kind, name
        assert symbol.address is not None and symbol.address >= analysis.parsed.preferred_base


@toolchain
def test_clang_lld_link_lldmap(tmp_path):
    """lld-link /lldmap lists relative virtual addresses in the old lld layout; a PE view places them by sections."""
    clang = shutil.which("clang")
    if clang is None or shutil.which("lld-link") is None:
        pytest.skip("clang and lld-link are not on PATH")
    (tmp_path / "prog.c").write_text(ARM_PROGRAM, encoding="utf-8")
    _run([clang, "--target=x86_64-pc-windows-msvc", "-fuse-ld=lld", "-O1", "-nostdlib", "-ffreestanding",
          "-Wl,/entry:entry_point", "-Wl,/subsystem:console", "-Wl,/lldmap:prog.lldmap", "-o", "prog.exe", "prog.c"],
         tmp_path)
    analysis = _parse(tmp_path / "prog.lldmap")
    assert analysis.detection.dialect == "lld"
    by_name = {s.name: s for s in analysis.parsed.symbols}
    for name, kind in NAMES.items():
        assert name in by_name and by_name[name].kind == kind, name
        assert 0 < by_name[name].address < 0x10000000, (name, hex(by_name[name].address))  # an RVA


@toolchain
def test_mingw_w64_gcc(tmp_path):
    """A mingw-w64 GNU ld map of a PE lists absolute addresses at the image base."""
    gcc = shutil.which("x86_64-w64-mingw32-gcc")
    if gcc is None:
        pytest.skip("x86_64-w64-mingw32-gcc is not on PATH")
    (tmp_path / "prog.c").write_text(PROGRAM, encoding="utf-8")
    _run([gcc, "-O1", "-o", "prog.exe", "prog.c", "-Wl,-Map=prog.map"], tmp_path)
    analysis = _parse(tmp_path / "prog.map")
    assert analysis.detection.dialect == "gnu-ld"
    by_name = {s.name: s for s in analysis.parsed.symbols}
    for name, kind in NAMES.items():
        assert name in by_name and by_name[name].kind == kind, name
        assert by_name[name].address >= 0x400000, (name, hex(by_name[name].address))


@pytest.mark.skipif(not SAMPLES, reason="set MAP_IMPORT_SAMPLES to a directory of maps with .expect.json sidecars")
def test_sample_directory():
    root = Path(SAMPLES)
    checked = 0
    for sidecar in sorted(root.rglob("*.expect.json")):
        target = sidecar.with_name(sidecar.name[:-len(".expect.json")])
        expected = json.loads(sidecar.read_text(encoding="utf-8"))
        data = target.read_bytes()
        detection = detect(head_lines(data, sniff_encoding(data[:65536])))
        assert detection.dialect == expected["format"], target.name
        analysis = _parse(target)
        assert len(analysis.parsed.symbols) >= int(expected.get("symbols", 1)), target.name
        by_name = {s.name: s for s in analysis.parsed.symbols}
        for name, address, kind in expected.get("contains", []):
            assert name in by_name and by_name[name].address == int(address, 0), (target.name, name)
            assert by_name[name].kind == kind, (target.name, name)
        checked += 1
    assert checked, f"no *.expect.json sidecars below {root}"


def _big_gnu_map(count):
    lines = ["Linker script and memory map", "", ".text           0x0000000000400000 0x%x" % (count * 16),
             " .text          0x0000000000400000 0x%x big.o" % (count * 16)]
    lines += ["                0x%016x                function_%07d" % (0x400000 + 16 * i, i) for i in range(count)]
    return ("\n".join(lines) + "\n").encode("ascii")


def _big_msvc_map(count):
    head = F.msvc_map().decode("ascii").split("\n")[:22]
    rows = [" 0001:%08x       function_%07d             %016x f   big.obj" % (16 * i, i, 0x140001000 + 16 * i)
            for i in range(count)]
    return ("\n".join(head + rows) + "\n").encode("ascii")


@pytest.mark.skipif(not PERF, reason="set MAP_IMPORT_PERF=1 to run the large-map benchmarks")
@pytest.mark.parametrize("builder, count, layout, seconds", [
    (_big_gnu_map, 2_000_000, ViewLayout.build(0x400000, 0x2400000, 0x400000, 8, False,
                                                [Region(0x400000, 0x2400000, x=True)]), 120.0),
    (_big_msvc_map, 1_000_000, ViewLayout.build(0x140000000, 0x142000000, 0x140000000, 8, False,
                                                 [Region(0x140001000, 0x142000000, x=True)]), 90.0),
])
def test_large_maps(builder, count, layout, seconds):
    data = builder(count)
    # CPU-time algorithmic-regression guard, not a benchmark: process_time() ignores other processes' load.
    started = time.process_time()
    analysis = analyze(data, layout)
    elapsed = time.process_time() - started
    assert len(analysis.plan.items) == count and analysis.certain
    assert elapsed < seconds, elapsed
    small = builder(count // 10)
    tracemalloc.start()
    try:
        analyze(small, layout)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < (count // 10) * 1024 + 16 * 1024 * 1024, peak / (count // 10)  # under 1 KiB per symbol
