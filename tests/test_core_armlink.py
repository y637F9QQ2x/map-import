from __future__ import annotations

import pytest

from map_import.core.model import DATA, FUNCTION, GLOBAL, LOCAL, MapSection

from mapfixtures import ARM_TABLE, armlink_map, parse, rows, text


@pytest.mark.parametrize("overlay", [False, True])
def test_image_symbol_table(overlay):
    parsed = parse(armlink_map(overlay=overlay), "armlink")
    assert parsed.arm_target
    expected = [(s.name, s.address, s.kind, s.size or None, s.thumb, LOCAL if s.local else GLOBAL)
                for s in ARM_TABLE if s.local] + \
               [(s.name, s.address, s.kind, s.size or None, s.thumb, GLOBAL) for s in ARM_TABLE if not s.local]
    assert rows(parsed) == expected
    main = next(s for s in parsed.symbols if s.name == "main")
    assert main.address == 0x08000210 and main.thumb and main.section == ".text.main" and main.origin == "main.o"
    assert parsed.stats.constants == 3 and parsed.stats.locals == 2 and parsed.stats.skipped == 2
    assert parsed.sections == (MapSection("ER_IROM1", None, 0x08000000, 0x450),
                               MapSection("RW_IRAM1", None, 0x20000000, 0x60))


def test_rows_outside_the_table_and_odd_objects():
    data = text([
        "    main  0x08000001   Thumb Code    4  main.o(.text)",
        "Image Symbol Table",
        "    Global Symbols",
        "    plain_object  0x20000000   Data    4  lib.o",
        "    arm_fn  0x00008000   ARM Code    4",
        "    bad_hex  0x" + "1" * 17 + "   Data    4  lib.o",
        "Memory Map of the image",
        "    after  0x08000005   Thumb Code    4  main.o(.text)",
    ])
    parsed = parse(data, "armlink")
    assert rows(parsed) == [("plain_object", 0x20000000, DATA, 4, False, GLOBAL),
                            ("arm_fn", 0x8000, FUNCTION, 4, False, GLOBAL)]
    assert parsed.symbols[0].origin == "lib.o" and parsed.symbols[0].section is None
    assert parsed.stats.skipped == 1
