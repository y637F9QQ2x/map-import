from __future__ import annotations

import pytest

from map_import.core.lld import HEADER, assigned_value, script_number
from map_import.core.model import DATA, FUNCTION, GLOBAL, LABEL, UNKNOWN

from mapfixtures import TABLE, lld_map, parse, rows, text


@pytest.mark.parametrize("width, lma, base", [(16, True, 0), (8, True, 0x10000), (16, False, 0), (8, False, 0x8000)])
def test_symbols_with_sizes_from_every_layout(width, lma, base):
    parsed = parse(lld_map(width=width, lma=lma, base=base), "lld")
    expected = [(s.name, base + s.address, s.kind, s.size, False, GLOBAL) for s in TABLE]
    assert [r for r in rows(parsed) if r[2] != LABEL] == expected
    labels = [(s.name, s.address, s.section) for s in parsed.symbols if s.kind == LABEL]
    assert labels == [("__etext", base + 0x1200, ".text"), ("_end", base + 0x5000, None)]
    assert "comment_marker" not in {s.name for s in parsed.symbols}
    assert [s.name for s in parsed.sections] == [".interp", ".text", ".rodata", ".data", ".bss", ".eh_frame"]
    main = parsed.symbols[0]
    assert main.section == ".text.main" and main.origin == "main.o"
    assert parsed.stats.skipped == 0


def test_header_variants():
    assert HEADER.match("             VMA              LMA     Size Align Out     In      Symbol")
    assert HEADER.match("     VMA      LMA     Size Align Out     In      Symbol")
    assert HEADER.match("         Address     Size Align Out     In      Symbol")
    assert not HEADER.match("VMA LMA Size")


def test_entries_need_the_header_and_valid_columns():
    header = "             VMA              LMA     Size Align Out     In      Symbol"
    data = text([
        "            1000             1000       10     1 before_header",
        header,
        "            1000             1000       10    16 .text",
        "            1000             1000       10    16         main.o:(.text)",
        "            1000             1000        0     1                 zero_size",
        "            1004             1004        8     1                 ns::K::f(int) const",
        "            zzzz             1004        8     1                 bad_address",
        "            1004             1004        8     x                 bad_align",
        "short",
        "            1010             1010        4     1         LONG ( 0x0 )",
        "            1014             1014        0     1         . = ALIGN ( 0x10 )",
        "            1020             1020       20    16         not an input section",
        "            1020             1020        4     1                 after_bad_input",
        "            1024             1024        0     1         PROVIDE ( __marker = . )",
        "            2000             2000       10    16 .data",
        "            2000             2000       10    16         lib.a(x.o):(.data.x)",
        "            2000             2000       10     1                 x",
        "               0                0       10     1 .debug_info",
        "               0                0       10     1         <internal>:(.debug_info)",
        "               0                0        0     1         debug_assign = .",
        "            3000             3000        0     1 ",
    ])
    parsed = parse(data, "lld")
    assert rows(parsed) == [
        ("zero_size", 0x1000, FUNCTION, None, False, GLOBAL),
        ("ns::K::f(int) const", 0x1004, FUNCTION, 8, False, GLOBAL),
        ("after_bad_input", 0x1020, FUNCTION, 4, False, GLOBAL),
        ("__marker", 0x1024, LABEL, None, False, GLOBAL),
        ("x", 0x2000, DATA, 0x10, False, GLOBAL),
    ]
    assert parsed.symbols[2].section == ".text" and parsed.symbols[4].origin == "lib.a(x.o)"
    assert parsed.stats.skipped == 3


def test_old_layout_with_64_bit_kernel_addresses():
    """Older lld: left-justified header, zero-padded 16-digit columns; addresses above 4 GiB are read."""
    data = text(["Address          Size             Align Out     In      Symbol",
                 "ffffffff80000000 0000000000001000  4096 .text",
                 "ffffffff80000000 0000000000000040    16         head.o:(.text)",
                 "ffffffff80000000 0000000000000000     1                 startup_64",
                 "ffffffff80000040 0000000000000010     1                 secondary_startup"])
    parsed = parse(data, "lld")
    assert rows(parsed) == [("startup_64", 0xFFFFFFFF80000000, FUNCTION, None, False, GLOBAL),
                            ("secondary_startup", 0xFFFFFFFF80000040, FUNCTION, 0x10, False, GLOBAL)]
    assert [(s.name, s.start) for s in parsed.sections] == [(".text", 0xFFFFFFFF80000000)]


def test_old_32_bit_layout_rejects_wider_addresses():
    data = text(["Address  Size     Align Out     In      Symbol",
                 "00001000 00000010    16 .text",
                 "00001000 00000010     1                 fits",
                 "123456789 00000004     1                 too_wide"])
    parsed = parse(data, "lld")
    assert rows(parsed) == [("fits", 0x1000, FUNCTION, 0x10, False, GLOBAL)] and parsed.stats.skipped == 1


def test_mapping_symbols_are_skipped():
    header = "     VMA      LMA     Size Align Out     In      Symbol"
    data = text([header,
                 "    1000     1000      100     4 .text",
                 "    1000     1000       40     4         main.o:(.text.main)",
                 "    1000     1000        0     1                 $t",
                 "    1001     1001       40     1                 main",
                 "    1030     1030        0     1                 $d.1",
                 "    1034     1034        0     1                 $x"])
    parsed = parse(data, "lld")
    assert rows(parsed) == [("main", 0x1001, FUNCTION, 0x40, False, GLOBAL)] and parsed.stats.skipped == 3


def _row(address: int, size: int, align: int, indent: int, body: str) -> str:
    return f"{address:16x} {address:16x} {size:8x} {align:5d} " + " " * indent + body


def test_assignments_are_labelled_at_their_value():
    """lld prints the location counter before an assignment, not the symbol's value (ld.lld 21 prints
    ``0 0 0 1 _Min_Stack_Size = 0x400``): only ``= .`` and plain numbers give a known address."""
    data = text([
        "             VMA              LMA     Size Align Out     In      Symbol",
        _row(0, 0, 1, 0, "_Min_Stack_Size = 0x400"),
        _row(0, 0, 1, 0, "sym = 4096"),
        _row(0, 0, 1, 0, "_estack = ORIGIN(RAM) + LENGTH(RAM)"),
        _row(0x1000, 0, 1, 0, ". = 0x1000"),
        _row(0x1000, 0x83, 4, 0, ".text"),
        _row(0x1000, 0x83, 4, 8, "a.o:(.text)"),
        _row(0x1000, 0, 1, 16, "foo"),
        _row(0x1083, 0, 1, 8, "big_end = ."),
        _row(0x1083, 0, 1, 8, "bar = 0x42 - 0x26"),
        _row(0x1083, 0, 1, 8, "PROVIDE ( sym3 = 42 )"),
        _row(0x1083, 0, 1, 8, "PROVIDE_HIDDEN(sym4 = 0x43)"),
        _row(0x1083, 0, 1, 8, "HIDDEN ( hidden_dot = . )"),
        _row(0x1083, 0, 1, 8, "x = ALIGN ( 8 )"),
        _row(0x1083, 0, 1, 8, "y += 4"),
        _row(0x1083, 0, 1, 8, "huge = 99999999999999999999"),
        _row(0x1083, 0, 1, 8, "after = ."),
        _row(0x2000, 0, 1, 0, "_end = ."),
    ])
    parsed = parse(data, "lld")
    labels = [(s.name, s.address, s.section) for s in parsed.symbols if s.kind == LABEL]
    assert labels == [("_Min_Stack_Size", 0x400, None), ("sym", 4096, None), ("big_end", 0x1083, ".text"),
                      ("sym3", 42, ".text"), ("sym4", 0x43, ".text"), ("hidden_dot", 0x1083, ".text"),
                      ("after", 0x1083, ".text"), ("_end", 0x2000, None)]
    assert [s.name for s in parsed.symbols if s.kind != LABEL] == ["foo"]
    assert parsed.stats.constants == 5 and parsed.stats.skipped == 0  # _estack, bar, x, y and huge


@pytest.mark.parametrize("body, value", [
    ("a = .", 0x1083), ("a = 0x400", 0x400), ("a = 42", 42), ("PROVIDE ( a = . )", 0x1083),
    ("PROVIDE(a = 0x10)", 0x10), ("PROVIDE_HIDDEN ( a = 7 )", 7), ("HIDDEN(a=.)", 0x1083),
    ("a = 0xffffffffffffffff", (1 << 64) - 1), ("a = 18446744073709551616", None), ("a = 0x42 - 0x26", None),
    ("a = ALIGN ( 8 )", None), ("a = LOADADDR ( .data )", None), ("a += 4", None), ("a <<= 1", None),
    ("PROVIDE ( a = 42", None), ("PROVIDE ( a = )", None), ("a = ", None), ("a = -1", None),
])
def test_assigned_value(body, value):
    assert assigned_value(body, 0x1083) == value


def test_number_forms_of_an_lld_script():
    """The map ld.lld 21.1.8 writes for ``_oct = 0400; _hexh = 400h; _kilo = 4K; _mega = 2M; _plain = 0x42;``
    at the top of a script (``nm`` of the output gives 0x190, 0x400, 0x1000, 0x200000 and 0x42)."""
    data = text([
        "             VMA              LMA     Size Align Out     In      Symbol",
        "               0                0        0     1 _oct = 0400",
        "               0                0        0     1 _hexh = 400h",
        "               0                0        0     1 _kilo = 4K",
        "               0                0        0     1 _mega = 2M",
        "               0                0        0     1 _plain = 0x42",
        "               0                0     1000     1 . = 0x1000",
        "            1040             1040        1    16 .text",
        "            1040             1040        1    16         a.o:(.text)",
        "            1040             1040        1     1                 _start",
        "            1041             1041        0     1         bar = 0x42 - 0x26",
        "            1041             1041        0     1         dot = .",
    ])
    parsed = parse(data, "lld")
    assert [(s.name, s.address) for s in parsed.symbols] == [
        ("_oct", 0x190), ("_hexh", 0x400), ("_kilo", 0x1000), ("_mega", 0x200000), ("_plain", 0x42),
        ("_start", 0x1040), ("dot", 0x1041)]
    assert parsed.stats.constants == 1  # bar: lld prints the location counter, not 0x1c


@pytest.mark.parametrize("token, value", [
    ("0x400", 0x400), ("0X400", 0x400), ("400h", 0x400), ("400H", 0x400), ("0400", 400), ("42", 42),
    ("4K", 4096), ("4k", 4096), ("2M", 2 << 20), ("2m", 2 << 20), ("0xffffffffffffffff", (1 << 64) - 1),
    ("", None), ("h", None), ("K", None), ("0x", None), ("0x10K", None), ("0x400h", None), ("4G", None),
    ("-1", None), ("1.5", None), ("12345678901234567890123", None), ("0x" + "1" * 17, None), ("4KK", None),
])
def test_script_number(token, value):
    assert script_number(token) == value


def test_an_input_section_without_a_name_leaves_symbols_in_the_output_section():
    data = text([
        "             VMA              LMA     Size Align Out     In      Symbol",
        _row(0x1000, 0x20, 4, 0, ".text"),
        _row(0x1000, 0x20, 4, 8, "a.o:()"),
        _row(0x1000, 4, 1, 16, "foo"),
        _row(0x1010, 0x10, 4, 8, "b.o:(\x01\x02)"),
        _row(0x1010, 4, 1, 16, "bar"),
    ])
    parsed = parse(data, "lld")
    assert [(s.name, s.kind, s.section, s.origin) for s in parsed.symbols] == [
        ("foo", FUNCTION, ".text", "a.o"), ("bar", UNKNOWN, None, "b.o")]


def test_a_32_bit_header_rejects_wider_addresses():
    data = text(["     VMA      LMA     Size Align Out     In      Symbol",
                 "123456789 123456789        4     1                 too_wide",
                 "    1000     1000        4     1 .mystery",
                 "    1000     1000        4     1                 fits"])
    parsed = parse(data, "lld")
    assert rows(parsed) == [("fits", 0x1000, UNKNOWN, 4, False, GLOBAL)] and parsed.stats.skipped == 1
