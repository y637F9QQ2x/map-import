from __future__ import annotations

import pytest

from map_import.core import ti
from map_import.core.errors import AnalysisCancelled
from map_import.core.model import DATA, FUNCTION, GLOBAL, POLL_WORK, UNKNOWN, Collector, MapSection
from map_import.core.text import Limits, iter_lines
from map_import.core.ti import linker_constant

from mapfixtures import parse, rows, text, ti_map


def test_arm_map():
    parsed = parse(ti_map(), "ti")
    assert parsed.arm_target
    assert rows(parsed) == [
        ("vectors", 0x0, UNKNOWN, None, False, GLOBAL),
        ("ResetISR", 0x26C, FUNCTION, None, True, GLOBAL),
        ("main", 0x5E8, FUNCTION, None, True, GLOBAL),
        ("C$$EXIT", 0xA70, FUNCTION, None, False, GLOBAL),
        ("g_table", 0xC00, DATA, None, False, GLOBAL),
        ("g_ui32Counter", 0x20000200, DATA, None, False, GLOBAL),
        ("outside_any_section", 0x20000300, UNKNOWN, None, False, GLOBAL),
    ]
    assert parsed.stats.constants == 4 and parsed.stats.skipped == 2
    assert MapSection(".TI.ramfunc.with_a_long_name", None, 0xC40, 0x10) in parsed.sections
    assert MapSection(".bss", None, 0x20000200, 4) in parsed.sections
    assert parsed.symbols[1].section == ".text"


def test_c2000_page_column_and_no_thumb():
    parsed = parse(ti_map(c2000=True), "ti")
    assert not parsed.arm_target
    by_name = {s.name: s for s in parsed.symbols}
    assert by_name["main"].address == 0x5E8 and not by_name["main"].thumb and by_name["main"].kind == FUNCTION
    assert len(parsed.symbols) == 7


def test_odd_addresses_on_other_targets_and_orphan_wrapped_names():
    data = text(["MSP430 Linker PC v21.6.0", "SECTION ALLOCATION MAP",
                 "*          0    00000c40    00000010     no pending name",
                 ".text      0    0000c000    00001000",
                 ".zero      0    00002000    00000000",
                 "GLOBAL SYMBOLS: SORTED BY Symbol Address", "0000c001  odd_function", "00002000  in_zero_section",
                 "ffffffffffffffffff  too_wide"])
    parsed = parse(data, "ti")
    assert not parsed.arm_target
    assert rows(parsed) == [("odd_function", 0xC001, FUNCTION, None, False, GLOBAL),
                            ("in_zero_section", 0x2000, UNKNOWN, None, False, GLOBAL)]
    assert [s.name for s in parsed.sections] == [".text", ".zero"]
    assert parsed.stats.skipped == 1


def test_c2000_pages_keep_program_and_data_apart():
    """Program page 0 and data page 1 overlap in address: a symbol takes the kind of a section on its own page."""
    data = text(["TMS320C2000 Linker PC v22.6.0", "SECTION ALLOCATION MAP",
                 "section   page    origin      length       input sections",
                 ".text      0    00008000    00000100",
                 ".ebss      1    00008000    00000100",
                 ".econst    1    00009000    00000010",
                 "GLOBAL SYMBOLS: SORTED BY Symbol Address",
                 "page  address   name", "----  -------   ----",
                 "0     00008010  _program_function", "1     00008010  _data_variable",
                 "0     00009000  _no_program_section_here", "1     00009004  _table",
                 "00008020  _no_page_column"])
    parsed = parse(data, "ti")
    kinds = {s.name: (s.kind, s.section) for s in parsed.symbols}
    assert kinds == {"_program_function": (FUNCTION, ".text"), "_data_variable": (DATA, ".ebss"),
                     "_no_program_section_here": (UNKNOWN, None), "_table": (DATA, ".econst"),
                     "_no_page_column": (DATA, ".ebss")}


def test_repeated_headings_and_late_sections():
    """Every symbol sees every section of the map, whatever the order of the parts."""
    data = text(["TI ARM Linker PC v20.2.5",
                 "GLOBAL SYMBOLS: SORTED BY Symbol Address", "00001001  early_function",
                 "SECTION ALLOCATION MAP", ".text      0    00001000    00000100",
                 "GLOBAL SYMBOLS: SORTED BY Symbol Address", "GLOBAL SYMBOLS: SORTED BY Symbol Address",
                 "20000000  late_data",
                 "SECTION ALLOCATION MAP", ".bss       0    20000000    00000010",
                 ".text.big  0    00000000    00010000"])
    parsed = parse(data, "ti")
    assert rows(parsed) == [("early_function", 0x1000, FUNCTION, None, True, GLOBAL),
                            ("late_data", 0x20000000, DATA, None, False, GLOBAL)]


def test_classifying_after_the_parse_polls_cancel():
    data = text(["TI ARM Linker PC v20.2.5", "SECTION ALLOCATION MAP", ".text      0    00001000    00100000",
                 "GLOBAL SYMBOLS: SORTED BY Symbol Address"] +
                [f"{0x1000 + 4 * i:08x}  function_{i}" for i in range(POLL_WORK)])
    collector = Collector("ti", "TI linker map", Limits(), lambda: True)
    with pytest.raises(AnalysisCancelled):
        ti.parse(iter_lines(data, "utf-8"), collector)


@pytest.mark.parametrize("name, constant", [
    ("__TI_static_base__", True), ("___TI_pprof_out_hndl", True), ("__STACK_SIZE", True), ("__SYSMEM_SIZE", True),
    (".text", True), ("___text__", True), ("__binit__", True), ("__STACK_END", False), ("main", False),
    ("_c_int00", False), ("____", False), ("C$$EXIT", False),
])
def test_linker_constants(name, constant):
    assert linker_constant(name) is constant
