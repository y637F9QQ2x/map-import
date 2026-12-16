from __future__ import annotations

import pytest

from map_import.core.lld import HEADER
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


def test_a_32_bit_header_rejects_wider_addresses():
    data = text(["     VMA      LMA     Size Align Out     In      Symbol",
                 "123456789 123456789        4     1                 too_wide",
                 "    1000     1000        4     1 .mystery",
                 "    1000     1000        4     1                 fits"])
    parsed = parse(data, "lld")
    assert rows(parsed) == [("fits", 0x1000, UNKNOWN, 4, False, GLOBAL)] and parsed.stats.skipped == 1
