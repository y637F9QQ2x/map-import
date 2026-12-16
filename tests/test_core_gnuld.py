from __future__ import annotations

import pytest

from map_import.core.gnuld import assignment_name, non_allocated, own_section
from map_import.core.model import DATA, FUNCTION, GLOBAL, LABEL, UNKNOWN, MapSection

from mapfixtures import gnu_expected, gnu_ld_map, parse, rows, text


def symbols_of(parsed):
    return [(s.name, s.address, s.kind, s.size) for s in parsed.symbols if s.kind != LABEL]


@pytest.mark.parametrize("width, base", [(16, 0), (8, 0x400000), (16, 0x555555554000)])
def test_symbols_sizes_and_kinds(width, base):
    parsed = parse(gnu_ld_map(width=width, base=base), "gnu-ld")
    expected = gnu_expected(base=base) + [("common_buf", base + 0x4120, DATA, 0x100)]
    assert sorted(symbols_of(parsed), key=lambda r: r[1]) == sorted(expected, key=lambda r: r[1])
    labels = {s.name: s.address for s in parsed.symbols if s.kind == LABEL}
    assert labels == {"__etext": base + 0x1200, "_edata": base + 0x4015, "_end": base + 0x4220}
    names = {s.name for s in parsed.symbols}
    assert not names & {"discarded_symbol", "not_a_symbol", "after_the_end", "etext", "__executable_start",
                        "helper_static", "local_flag"}
    assert [(s.name, s.start) for s in parsed.sections] == [
        (".text", base + 0x1000), (".rodata", base + 0x2000), (".data", base + 0x4010), (".bss", base + 0x4020),
        (".eh_frame", base + 0x3000)]
    assert not [s for s in parsed.symbols if "relaxing" in s.name]  # size-column notes are not symbols
    main = next(s for s in parsed.symbols if s.name == "main")
    assert main.section == ".text.main" and main.origin == "main.o"
    start = next(s for s in parsed.symbols if s.name == "_start")
    assert start.size is None and start.origin == "/usr/lib/crt1.o"
    wrapped = next(s for s in parsed.symbols if s.name == "parse_options_with_a_long_name")
    assert wrapped.size == 0x40 and wrapped.section == ".text.parse_options_with_a_long_name"
    assert parsed.stats.skipped == 0


def test_shared_input_sections_give_no_sizes():
    data = text([
        "Linker script and memory map", "",
        "                0x0000000000400000                PROVIDE (__executable_start = SEGMENT_START (\"x\", 0x400000))",
        ".text           0x0000000000401000      0x100",
        " .text          0x0000000000401000       0x80 main.o",
        "                0x0000000000401000                first",
        "                0x0000000000401040                second",
        "                0x0000000000401060                third",
        " .text          0x0000000000401080       0x10 one.o",
        "                0x0000000000401084                not_at_start",
        " .text.unknown_kind_check",
        "                0x0000000000401090       0x10 two.o",
        "                0x0000000000401090                at_start",
        " .mystery       0x0000000000401100       0x20 three.o",
        "                0x0000000000401100                mystery_symbol",
        "                0xZZ                not_hex",
        "                0x0000000000401100        0x4 LONG 0x0",
        "                0x0000000000401100                ASSERT ((. == 0x0), \"x\")",
        "                0x0000000000401100                . = ALIGN (0x10)",
        "                0x0000000000401100                .",
        "                0x0000000000401100",
        " KEEP (*(.init))", " FILL mask 0x90", " *fill*         0x0000000000401120        0xe ",
        "custom_region   0x0000000020000000       0x40 load address 0x0000000008001000",
        " .data          0x0000000020000000       0x40 main.o",
        "                0x0000000020000000                in_custom",
        "                0x0000000020000010                ns::K::operator=(ns::K const&)",
        "                0x0000000020000020                total_count = (count * 0x4)",
        ".stab           0x0000000000000000      0x100",
        " .stab          0x0000000000000000      0x100 main.o",
        "                0x0000000000000000                stab_symbol",
        "/DISCARD/", " *(.note.GNU-stack)",
        ".gnu.version_r",
        "                0x0000000000400480       0x30",
        " .gnu.version_r",
        "                0x0000000000400480       0x30 main.o",
        "                0x0000000000400480                in_wrapped_output",
        "SEARCH_DIR(\"=/usr/lib\")",
        "                0x0000000000400490                after_keyword",
        "lonely_output",
        "OUTPUT(a.out elf64-x86-64)",
    ])
    parsed = parse(data, "gnu-ld")
    assert rows(parsed) == [
        ("__executable_start", 0x400000, LABEL, None, False, GLOBAL),
        ("first", 0x401000, FUNCTION, None, False, GLOBAL),
        ("second", 0x401040, FUNCTION, None, False, GLOBAL),
        ("third", 0x401060, FUNCTION, None, False, GLOBAL),
        ("not_at_start", 0x401084, FUNCTION, None, False, GLOBAL),
        # The single symbol at the start of a section that is not named after it gets no size: the section may
        # hold statics GNU ld does not list (only per-symbol sections and COMMON blocks give sizes).
        ("at_start", 0x401090, FUNCTION, None, False, GLOBAL),
        ("mystery_symbol", 0x401100, UNKNOWN, None, False, GLOBAL),
        ("in_custom", 0x20000000, DATA, None, False, GLOBAL),
        ("ns::K::operator=(ns::K const&)", 0x20000010, DATA, None, False, GLOBAL),
        ("total_count", 0x20000020, LABEL, None, False, GLOBAL),
        ("in_wrapped_output", 0x400480, UNKNOWN, None, False, GLOBAL),
        ("after_keyword", 0x400490, UNKNOWN, None, False, GLOBAL),
    ]
    assert parsed.stats.skipped == 1
    assert MapSection("custom_region", None, 0x20000000, 0x40) in parsed.sections
    assert MapSection(".gnu.version_r", None, 0x400480, 0x30) in parsed.sections
    assert not [s for s in parsed.sections if s.name in (".stab", "/DISCARD/")]


def test_sizes_only_from_sections_of_their_own():
    """Without -fdata-sections an object's .data holds its global first and its statics after: no size."""
    data = text([
        "Linker script and memory map", "",
        ".data           0x0000000020000000       0x60",
        " .data          0x0000000020000000       0x20 main.o",
        "                0x0000000020000000                counter",
        " .data.table    0x0000000020000020       0x10 main.o",
        "                0x0000000020000020                table",
        " .bss.startup.buf",
        "                0x0000000020000030       0x10 main.o",
        "                0x0000000020000030                buf",
        " .rodata.str1.1 0x0000000020000040        0x8 main.o",
        "                0x0000000020000040                str1",
        " .rodata._ZN2ns5tableE",
        "                0x0000000020000048        0x8 main.o",
        "                0x0000000020000048                ns::table",
        " .rodata.other  0x0000000020000050        0x8 main.o",
        "                0x0000000020000050                ns::other(int)",
        " COMMON         0x0000000020000058        0x8 main.o",
        "                0x0000000020000058                common_one",
    ])
    sizes = {s.name: s.size for s in parse(data, "gnu-ld").symbols}
    assert sizes == {"counter": None, "table": 0x10, "buf": 0x10, "str1": None, "ns::table": 0x8,
                     "ns::other(int)": None, "common_one": 0x8}


@pytest.mark.parametrize("section, name, own", [
    (".text.main", "main", True), (".text.startup.main", "main", True), (".data.rel.ro.table", "table", True),
    ("COMMON", "x", True), (".text._ZN2ns1fEi", "ns::f(int)", True), (".text", "main", False),
    (".data", "counter", False), (".text.unlikely", "main", False), (".mystery", "mystery_symbol", False),
    (".text.other", "ns::f(int)", False), ("main", "main", False), (".main", "main", False),
])
def test_own_section(section, name, own):
    assert own_section(section, name) is own


def test_headings_switch_modes():
    data = text([
        "                0x0000000000001000                before_any_heading",
        "Discarded input sections",
        "                0x0000000000002000                discarded",
        "Linker script and memory map",
        "                0x0000000000003000                mapped",
        "Cross Reference Table",
        "                0x0000000000004000                cross_referenced",
    ])
    assert [s.name for s in parse(data, "gnu-ld").symbols] == ["before_any_heading", "mapped"]


@pytest.mark.parametrize("line, name", [
    ("_end = .", "_end"), ("PROVIDE (__etext = .)", "__etext"), ("PROVIDE_HIDDEN (__init_array_start = .)",
                                                                  "__init_array_start"),
    ("HIDDEN(x = .)", "x"), ("x += 0x4", "x"), ("x <<= 1", "x"), ("x =", "x"),
    (". = ALIGN (0x8)", None), ("operator=(A const&)", None), ("x == y", None), ("main", None),
    ("ns::f(int)", None), ("PROVIDE (. = 0)", None),
])
def test_assignment_name(line, name):
    assert assignment_name(line) == name


@pytest.mark.parametrize("name, result", [
    (".debug_info", True), (".zdebug_line", True), (".comment", True), (".stab", True), (".stabstr", True),
    (".ARM.attributes", True), (".riscv.attributes", True), ("/DISCARD/", True), (".symtab", True),
    (".text", False), (".data", False), (".note.gnu.build-id", False), ("custom", False),
])
def test_non_allocated(name, result):
    assert non_allocated(name) is result
