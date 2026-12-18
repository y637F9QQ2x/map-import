"""Adversarial scale: hostile constructs repeated to megabytes stay linear in work and bounded in memory.

The fuzz tests use seeds of a few KiB, so super-linear paths cannot show there.  Each test here builds one
hostile shape at 1 to 7 MB and checks its result functionally (and, where the work itself is the risk, counts
it), and, where memory is the risk, its traced peak.  Its CPU time (far above the measured cost of a linear
reader, far below what a quadratic one takes on the same input) is machine-dependent, so it is asserted only
with ``MAP_IMPORT_PERF=1``.
"""

from __future__ import annotations

import os
import time
import tracemalloc
import unicodedata

import pytest

from map_import.core import gnuld, lld, model, ti
from map_import.core.errors import AnalysisCancelled, MapImportError
from map_import.core.importer import analyze
from map_import.core.model import FUNCTION, LABEL
from map_import.core.rebase import Region, ViewLayout
from map_import.core.text import Limits

import mapfixtures as F

LAYOUT = ViewLayout.build(0, 1 << 48, 0x140000000, 8, True,
                          [Region(0x1000, 0x5000, x=True), Region(0x08000000, 0x08100000, x=True),
                           Region(0x140000000, 0x160000000, x=True)])
#: CPU seconds any one hostile input may take (measured: well under one second each).
SECONDS = 10.0
#: CPU-time bounds are machine-dependent, so they are asserted only with MAP_IMPORT_PERF=1 (as the README says).
PERF = os.environ.get("MAP_IMPORT_PERF") == "1"
ZWSP = chr(0x200B)
DIALECTS = ("msvc", "gnu-ld", "lld", "armlink", "iar", "ti", "splat", "dtk", "list")
SEEDS = {
    "msvc": F.msvc_map(), "gnu-ld": F.gnu_ld_map(), "lld": F.lld_map(), "armlink": F.armlink_map(),
    "iar": F.iar_map(), "ti": F.ti_map(), "splat": F.splat_symbols(), "dtk": F.dtk_symbols(),
    "list": F.list_nm(sizes=True),
}


def timed(data: bytes, forced_format: str = "auto", should_cancel=None):
    started = time.process_time()
    try:
        result = analyze(data, LAYOUT, forced_format=forced_format, should_cancel=should_cancel)
    except MapImportError as exc:
        result = exc
    return result, time.process_time() - started


def traced(data: bytes, forced_format: str = "auto"):
    tracemalloc.start()
    try:
        result, seconds = timed(data, forced_format)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, seconds, peak


def test_msvc_contributions_interleaved_with_publics():
    """20,000 cycles of contribution heading, row, publics heading, public: each segment is sorted once."""
    lines = [" app", " Preferred load address is 0000000140000000"]
    for index in range(20000):
        lines += [" Start         Length     Name                   Class",
                  f" 0001:{(index * 7919 % 20000) * 16:08x} 00000010H .text$x{index} CODE",
                  "  Address         Publics by Value              Rva+Base               Lib:Object",
                  f" 0001:{index * 16:08x}       sym_{index}   {0x140001000 + index * 16:016x}     a.obj"]
    data = F.text(lines)
    assert len(data) > 4_000_000
    analysis, seconds = timed(data)
    if PERF:
        assert seconds < SECONDS, seconds
    assert len(analysis.parsed.symbols) == 20000 and {s.kind for s in analysis.parsed.symbols} == {LABEL}


def test_ti_symbol_table_headings_repeated_after_many_sections():
    """65,000 sections, then 100,000 repeated symbol-table headings: no re-sorting per heading."""
    lines = ["TI ARM Linker PC v20.2.5", "SECTION ALLOCATION MAP"]
    lines += [f".s{index:<8} 0    {0x1000 + 16 * index:08x}    00000010" for index in range(65000)]
    lines += ["GLOBAL SYMBOLS: SORTED BY Symbol Address"] * 100000 + ["00001001  only_symbol"]
    analysis, seconds = timed(F.text(lines))
    if PERF:
        assert seconds < SECONDS, seconds
    assert len(analysis.parsed.sections) == 65000 and [s.name for s in analysis.parsed.symbols] == ["only_symbol"]


@pytest.mark.parametrize("padding", ["", "# a comment"])
def test_symbol_list_padding_is_not_buffered(padding):
    """Ten entries, then a million blank or comment lines: the layout vote buffers entry lines only."""
    data = F.text([f"{0x1000 + 4 * index:08x} s{index}" for index in range(10)] + [padding] * 1_000_000)
    analysis, seconds, peak = traced(data)
    assert peak < 32 * 1024 * 1024, (seconds, peak)
    if PERF:
        assert seconds < SECONDS, seconds
    assert len(analysis.parsed.symbols) == 10 and analysis.parsed.stats.lines == 1_000_010


@pytest.mark.parametrize("dialect", DIALECTS)
def test_a_256_kib_line(dialect):
    """A 256 KiB run of one character joined to a map's first line: skipped as one over-long line."""
    data = b"x" * (256 * 1024) + SEEDS[dialect]
    analysis, seconds = timed(data, dialect)
    if PERF:
        assert seconds < SECONDS, seconds
    assert not isinstance(analysis, MapImportError) and analysis.parsed.stats.long_lines == 1
    tail, seconds = timed(SEEDS[dialect] + b"y" * (256 * 1024), dialect)  # the same at the end, without a newline
    assert not isinstance(tail, MapImportError)
    if PERF:
        assert seconds < SECONDS, seconds


def _format_character_lines(dialect: str, count: int = 16) -> bytes:
    """``count`` table rows whose names are 60,000 zero-width spaces (each cleans to nothing), in ``dialect``."""
    name = ZWSP * 60000
    head = {
        "msvc": ["  Address         Publics by Value              Rva+Base               Lib:Object"],
        "gnu-ld": ["Linker script and memory map", ".text           0x0000000000001000      0x100",
                   " .text          0x0000000000001000      0x100 a.o"],
        "lld": ["             VMA              LMA     Size Align Out     In      Symbol",
                "            1000             1000      100    16 .text"],
        "armlink": ["Image Symbol Table"], "iar": ["*** ENTRY LIST"],
        "ti": ["GLOBAL SYMBOLS: SORTED BY Symbol Address"], "splat": [], "dtk": [], "list": [],
    }[dialect]
    row = {
        "msvc": f" 0001:00000010       {name} 0000000140001010 f   a.obj",
        "gnu-ld": f"                0x0000000000001010                {name}",
        "lld": f"            1010             1010        4     1                 {name}",
        "armlink": f"    {name} 0x08000001   Thumb Code    4  a.o(.text)",
        "iar": f"{name} 0x800 0x4 Code Gb a.o [1]",
        "ti": f"00001000  {name}",
        "splat": f"{name} = 0x80001000; // type:func",
        "dtk": f"{name} = .text:0x80001000; // type:function",
        "list": f"1000 {name}",
    }[dialect]
    return F.text(head + [row] * count)


@pytest.mark.parametrize("dialect", DIALECTS)
def test_64k_character_names_of_format_characters(dialect):
    data = _format_character_lines(dialect)
    assert len(data) > 2_000_000
    result, seconds = timed(data, dialect)
    if PERF:
        assert seconds < SECONDS, seconds
    assert isinstance(result, MapImportError) and "No symbols were found" in str(result)


#: ``unicodedata.category`` calls a whole file may cost: a shared name cleaned once per symbol would cost
#: 20,000 x 60,000.
CATEGORY_BUDGET = 1_000_000


def _shared_name_lines(dialect: str, filler: str, rows: int) -> bytes:
    """One section (and origin) name of 60,000 characters shared by ``rows`` symbol rows, in ``dialect``."""
    section = ".text." + filler * 60000
    if dialect == "gnu-ld":
        head = ["Linker script and memory map", ".text           0x0000000000001000 0x100000",
                " " + section,  # a wrapped input section name, its fields and origin on the next line
                "                0x0000000000001000   0x100000 a.o" + filler * 60000]
        body = [f"                0x{0x1000 + 16 * index:016x}                s{index}" for index in range(rows)]
    elif dialect == "lld":
        half = filler * 30000
        head = ["             VMA              LMA     Size Align Out     In      Symbol",
                f"{0x1000:16x} {0x1000:16x} {0x100000:8x} {16:5d} .text",
                f"{0x1000:16x} {0x1000:16x} {0x100000:8x} {16:5d}         a.o{half}:(.text.{half})"]
        body = [f"{0x1000 + 16 * index:16x} {0x1000 + 16 * index:16x} {4:8x} {1:5d}                 s{index}"
                for index in range(rows)]
    else:
        head = ["TI ARM Linker PC v20.2.5", "SECTION ALLOCATION MAP", section, "*          0    00001000    00100000",
                "GLOBAL SYMBOLS: SORTED BY Symbol Address"]
        body = [f"{0x1000 + 16 * index:08x}  s{index}" for index in range(rows)]
    return F.text(head + body)


@pytest.mark.parametrize("filler", ["\x01", ZWSP])
@pytest.mark.parametrize("dialect", ["gnu-ld", "lld", "ti"])
def test_a_long_shared_section_name_is_cleaned_once(monkeypatch, dialect, filler):
    """20,000 symbols under one 60,000-character section (and origin) name: the name is cleaned when it is read,
    not once per symbol, so the work stays proportional to the file."""
    rows = 20000
    data = _shared_name_lines(dialect, filler, rows)
    calls = [0]

    class Counting:
        @staticmethod
        def category(char):
            calls[0] += 1
            if calls[0] > CATEGORY_BUDGET:
                raise AssertionError("a shared name is cleaned again for every symbol")
            return unicodedata.category(char)

    monkeypatch.setattr(model, "unicodedata", Counting)
    started = time.process_time()
    parsed = F.parse(data, dialect)
    seconds = time.process_time() - started
    assert len(parsed.symbols) == rows and calls[0] < CATEGORY_BUDGET
    assert {s.kind for s in parsed.symbols} == {FUNCTION}
    assert all(len(s.section) <= 256 and len(s.origin) <= 256 for s in parsed.symbols)
    assert {s.section for s in parsed.symbols} == {".text."}
    if dialect != "ti":
        assert {s.origin for s in parsed.symbols} == {"a.o"}
    if PERF:
        assert seconds < SECONDS, seconds


#: ``unicodedata.category`` and ``kind_from_section`` calls for a file whose shared names stay non-printable after
#: cleaning: re-scanning them per symbol would cost 20,000 x 256 x 2 and 20,000 calls.
KEPT_CATEGORY_BUDGET = 50_000
KIND_BUDGET = 100


@pytest.mark.parametrize("filler", ["", "͸"])  # a private-use and an unassigned character: both are kept
@pytest.mark.parametrize("dialect", ["gnu-ld", "lld", "ti"])
def test_a_shared_name_that_stays_non_printable_is_scanned_once(monkeypatch, dialect, filler):
    """Characters that cleaning keeps leave a 256-character shared name that is still not printable text: it is
    scanned (and its section kind worked out) once, not once for each of the 20,000 symbols that carry it."""
    rows = 20000
    data = _shared_name_lines(dialect, filler, rows)
    calls = [0]
    kinds = [0]

    class Counting:
        @staticmethod
        def category(char):
            calls[0] += 1
            if calls[0] > KEPT_CATEGORY_BUDGET:
                raise AssertionError("a shared name is scanned again for every symbol")
            return unicodedata.category(char)

    reader = {"gnu-ld": gnuld, "lld": lld, "ti": ti}[dialect]

    def counting_kind(name, _real=reader.kind_from_section):
        kinds[0] += 1
        return _real(name)

    monkeypatch.setattr(model, "unicodedata", Counting)
    monkeypatch.setattr(reader, "kind_from_section", counting_kind)
    started = time.process_time()
    parsed = F.parse(data, dialect)
    seconds = time.process_time() - started
    assert len(parsed.symbols) == rows and calls[0] < KEPT_CATEGORY_BUDGET and kinds[0] < KIND_BUDGET
    assert {s.kind for s in parsed.symbols} == {FUNCTION}
    assert {s.section for s in parsed.symbols} == {(".text." + filler * 300)[:256]}
    if dialect != "ti":
        assert {s.origin for s in parsed.symbols} == {("a.o" + filler * 300)[:256]}
    if PERF:
        assert seconds < SECONDS, seconds


def test_memory_per_symbol():
    """About 500 bytes per symbol while a whole import is planned (the cap of two million stays near 1 GiB)."""
    count = 50000
    data = F.text([f"{0x140001000 + 16 * index:016x} T function_{index:07d}" for index in range(count)])
    analysis, seconds, peak = traced(data)
    assert len(analysis.plan.items) == count
    if PERF:
        assert seconds < SECONDS, seconds
    assert peak < count * 1024 + 8 * 1024 * 1024, peak / count


def test_cancel_is_asked_while_long_lines_are_read():
    """Few, long lines: the reader asks before every 1 MiB window, not only every 4096 lines."""
    data = _format_character_lines("list", count=32)  # about 5.8 MB in 32 lines
    windows = -(-len(data) // (1024 * 1024))
    asked = []

    def cancel() -> bool:
        asked.append(1)
        return len(asked) > windows + 2  # after hashing (one poll per window), two windows into the reading

    with pytest.raises(AnalysisCancelled, match="reading the file"):
        analyze(data, LAYOUT, forced_format="list", should_cancel=cancel)
