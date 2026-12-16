from __future__ import annotations

import pytest

from map_import.core.model import DATA, FUNCTION, GLOBAL, LABEL, LOCAL, WEAK

from mapfixtures import ARM_TABLE, IAR_WEAK, iar_map, parse, rows, text


@pytest.mark.parametrize("separators", [True, False])
def test_entry_list_on_arm(separators):
    parsed = parse(iar_map(separators=separators), "iar")
    assert parsed.arm_target
    expected = [(".iar.init_table$$Base", 0x08000174, LABEL, None, False, GLOBAL)]
    expected += [(s.name, s.address, s.kind, s.size or None, s.thumb, LOCAL if s.local else GLOBAL)
                 for s in ARM_TABLE]
    expected.append(("odd_data_byte", 0x20000051, DATA, 1, False, GLOBAL))
    assert rows(parsed) == expected
    assert parsed.symbols[0].origin == "- Linker created -" and parsed.symbols[1].origin == "startup.o [1]"
    assert "after_table" not in {s.name for s in parsed.symbols}
    assert parsed.stats.locals == 2 and parsed.stats.skipped == 1


def test_other_targets_keep_odd_code_addresses():
    parsed = parse(iar_map(arm=False, separators=False), "iar")
    assert not parsed.arm_target
    main = next(s for s in parsed.symbols if s.name == "main")
    assert main.address == 0x08000210 and not main.thumb  # the generator wrote no Thumb bit for STM8
    data = text(["# IAR ELF Linker V3.10.1.201 for STM8", "*** ENTRY LIST",
                 "odd_function        0x8081   0x10  Code  Gb  main.o [1]"])
    assert rows(parse(data, "iar")) == [("odd_function", 0x8081, FUNCTION, 0x10, False, GLOBAL)]


@pytest.mark.parametrize("separators", [True, False])
def test_weak_entries(separators):
    parsed = parse(iar_map(separators=separators, weak_handlers=True), "iar")
    weak = [r for r in rows(parsed) if r[5] == WEAK]
    assert weak == [(name, address, FUNCTION, 2, True, WEAK) for name, address in IAR_WEAK]
    assert parsed.stats.skipped == 1  # only the "not a row either" line, as without the weak entries
    single = text(["*** ENTRY LIST", "HardFault_Handler 0x800'01f3 Code Wk startup.o [1]"])
    assert rows(parse(single, "iar")) == [("HardFault_Handler", 0x80001F3, FUNCTION, None, False, WEAK)]


def test_decimal_sizes_and_malformed_rows():
    data = text(["*** ENTRY LIST", "", "name_only",
                 "                    0x100   16  Code  Gb  a.o [1]",
                 "bad_address         0x12'34'5678'9abc'def0'1234   4  Data  Gb  a.o",
                 "bad_size            0x200   0x1'00000000000000000  Data  Gb  a.o",
                 "flagless            0x300   4  Data  Lc",
                 "two tokens"])
    parsed = parse(data, "iar")
    assert rows(parsed) == [("name_only", 0x100, FUNCTION, 16, False, GLOBAL),
                            ("bad_size", 0x200, DATA, None, False, GLOBAL),  # an unreadable size is dropped
                            ("flagless", 0x300, DATA, 4, False, LOCAL)]
    assert parsed.stats.skipped == 2
