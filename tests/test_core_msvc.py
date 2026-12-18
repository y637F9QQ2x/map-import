from __future__ import annotations

import pytest

from map_import.core import msvc
from map_import.core.errors import AnalysisCancelled
from map_import.core.importer import analyze
from map_import.core.model import DATA, FUNCTION, GLOBAL, LABEL, LOCAL, POLL_WORK, UNKNOWN, Collector, MapSection
from map_import.core.rebase import Region, ViewLayout, ViewSection
from map_import.core.text import Limits, iter_lines, parse_offset

from mapfixtures import TABLE, msvc_map, parse, rows, symbol_exporter_map, text

BASE = 0x140000000


def test_publics_statics_and_contributions():
    parsed = parse(msvc_map(), "msvc")
    assert parsed.preferred_base == BASE and not parsed.arm_target
    assert rows(parsed) == [
        ("__ImageBase", BASE, LABEL, None, False, GLOBAL),
        ("main", BASE + 0x1140, FUNCTION, None, False, GLOBAL),
        ("compute_something", BASE + 0x1170, FUNCTION, None, False, GLOBAL),
        ("parse_options_with_a_long_name", BASE + 0x11C0, FUNCTION, None, False, GLOBAL),
        ("table", BASE + 0x2000, DATA, None, False, GLOBAL),
        ("counter", BASE + 0x4010, DATA, None, False, GLOBAL),
        ("zeroed", BASE + 0x4020, DATA, None, False, GLOBAL),
        ("__imp_GetProcAddress", BASE + 0x2040, DATA, None, False, GLOBAL),
        ("helper_static", BASE + 0x11A0, FUNCTION, None, False, LOCAL),
        ("local_flag", BASE + 0x4014, DATA, None, False, LOCAL),
    ]
    main = parsed.symbols[1]
    assert main.location == (1, 0x140) and main.origin == "main.o"
    assert parsed.symbols[0].location is None and parsed.symbols[0].origin == "<linker-defined>"
    assert parsed.symbols[7].origin == "kernel32:KERNEL32.dll"
    assert parsed.stats.constants == 1 and parsed.stats.locals == 2 and parsed.stats.skipped == 0
    assert parsed.sections[0] == MapSection(".text", 1, BASE + 0x1000, 0x180, "CODE", 0)
    assert [(s.name, s.number, s.start) for s in parsed.sections] == [
        (".text", 1, BASE + 0x1000), (".text", 1, BASE + 0x1180), (".rdata", 2, BASE + 0x2000),
        (".idata", 2, BASE + 0x2040), (".00cfg", 2, BASE + 0x2188), (".data", 3, BASE + 0x4000),
        (".bss", 3, BASE + 0x4020)]


def test_32_bit_map():
    parsed = parse(msvc_map(preferred=0x400000, bits=32), "msvc")
    assert parsed.preferred_base == 0x400000
    assert ("main", 0x401140, FUNCTION, None, False, GLOBAL) in rows(parsed)


def test_map_without_the_rva_column_keeps_locations():
    parsed = parse(msvc_map(rva=False), "msvc")
    assert all(s.address is None and s.location is not None for s in parsed.symbols)
    kinds = {s.name: s.kind for s in parsed.symbols}
    assert kinds["main"] == UNKNOWN and kinds["table"] == DATA and kinds["counter"] == DATA
    assert parsed.stats.constants == 2  # __guard_flags and the plain __ImageBase line in segment 0
    assert all(s.start is None for s in parsed.sections)
    assert {s.name: s.location for s in parsed.symbols}["zeroed"] == (3, 0x20)


def test_malformed_lines_are_skipped():
    data = text([
        " Preferred load address is nothex", " Preferred load address is", " Start         Length     Name   Class",
        " 0001:00000000 00000100 .text CODE", " 0001:00000000 zzzzH .text CODE", " 0001:00000000 00000100H",
        " 0001:00000000 00000100H .text$mn CODE", " 0002:00000000 00000100H .weird",
        "  Address         Publics by Value              Rva+Base               Lib:Object",
        " 0001:00000000", " 0001:00000010 label_in_code 0000000000401010   lib.obj",
        " 0001:00000020 func 0000000000401020 f i lib.obj", " 0002:00000000 classless 0000000000402000",
        " 0001:00000900 past_contribution 0000000000401900", " 0005:00000000 nowhere 0000000000405000",
        " 0001:00000030 no_rva_but_object lib.obj", " entry point at        0001:00000020",
        " ZZZZ:00000000 not_a_location", " Exports", "", "  ordinal    name", " 0001:00000040 export_like",
        " Static symbols", " 0001:00000050 static_one 0000000000401050 f lib.obj",
        " Line numbers for x.obj(x.c) segment .text", " 0001:00000060 line_like 0000000000401060",
        " FIXUPS: 1234 5678", " 0001:00000070 fixup_like 0000000000401070",
    ])
    parsed = parse(data, "msvc")
    assert parsed.preferred_base is None
    assert rows(parsed) == [
        ("label_in_code", 0x401010, LABEL, None, False, GLOBAL),
        ("func", 0x401020, FUNCTION, None, False, GLOBAL),
        ("classless", 0x402000, UNKNOWN, None, False, GLOBAL),
        ("past_contribution", 0x401900, UNKNOWN, None, False, GLOBAL),
        ("nowhere", 0x405000, UNKNOWN, None, False, GLOBAL),
        ("no_rva_but_object", None, UNKNOWN, None, False, GLOBAL),
        ("static_one", 0x401050, FUNCTION, None, False, LOCAL),
    ]
    assert parsed.symbols[5].origin == "lib.obj" and parsed.symbols[5].location == (1, 0x30)
    assert parsed.stats.skipped == 4
    assert [(s.name, s.klass, s.start) for s in parsed.sections] == [(".text", "CODE", 0x401000),
                                                                     (".weird", None, 0x402000)]


def test_segment_bases_need_a_public_with_an_address():
    data = text([" Start         Length     Name   Class", " 0001:00000000 00000100H .text CODE",
                 " 0002:00000000 00000100H .data DATA", "  Address  Publics by Value",
                 " 0001:00000010 below_zero 0000000000000004 f lib.obj",
                 " 0001:00000020 good 0000000000401020 f lib.obj"])
    parsed = parse(data, "msvc")
    assert parsed.sections[0].start == 0x401000 and parsed.sections[1].start is None


def test_every_table_symbol_comes_back():
    names = {s.name for s in parse(msvc_map(), "msvc").symbols}
    assert {sym.name for sym in TABLE} <= names


def test_symbol_exporter_maps_read_back_symbols_outside_every_section():
    parsed = parse(symbol_exporter_map(), "msvc")
    assert rows(parsed) == [
        ("__dos_header", BASE, UNKNOWN, None, False, GLOBAL),
        ("in_gap", BASE + 0x3000, UNKNOWN, None, False, GLOBAL),
        ("main", BASE + 0x1140, FUNCTION, None, False, GLOBAL),
        ("counter", BASE + 0x4010, DATA, None, False, GLOBAL),
        ("helper_static", BASE + 0x11A0, FUNCTION, None, False, LOCAL),
    ]
    assert parsed.symbols[0].location is None and parsed.stats.constants == 0
    data = text([" Start         Length     Name   Class", " 0001:00000000 00000100H .text CODE",
                 "  Address         Publics by Value              Rva+Base               Lib:Object",
                 " 0000:00000000 absolute_one 0000000000000010 <absolute>", " 0000:00000000 no_address",
                 " 0000:00401234 outside_flagged 0000000000401234 f lib.obj"])
    parsed = parse(data, "msvc")
    assert rows(parsed) == [("outside_flagged", 0x401234, FUNCTION, None, False, GLOBAL)]
    assert parsed.stats.constants == 2


def test_classifying_after_the_parse_polls_cancel():
    rows_ = [f" 0001:{16 * i:08x}       data_{i:06d}             {0x140001000 + 16 * i:016x}     big.obj"
             for i in range(POLL_WORK)]
    data = msvc_map(extra_publics=rows_)
    collector = Collector("msvc", "Microsoft LINK /MAP", Limits(), lambda: True)
    with pytest.raises(AnalysisCancelled):
        msvc.parse(iter_lines(data, "utf-8"), collector)  # the reading itself is not asked here
    assert collector.symbol_count > POLL_WORK


def test_segment_starts_past_64_bits_stay_unknown():
    """A contribution offset plus a public's segment base past 2**64 is no section start (as Collector.section keeps
    it), so no address mapping is derived from it and every reported delta reads back as an offset."""
    publics = [f" 0001:{16 * index:08x}       f{index}   {0xFFFFFFFFFFFFFF00 + 16 * index:016x} f   a.obj"
               for index in range(20)]
    data = text([" Start         Length     Name                   Class",
                 " 0001:fffffffffffff000 00001000H .text CODE",
                 "  Address         Publics by Value              Rva+Base               Lib:Object"] + publics)
    parsed = parse(data, "msvc")
    assert [(s.name, s.number, s.start) for s in parsed.sections] == [(".text", 1, None)]
    layout = ViewLayout.build(0x1000, 0x5000, 0x1000, 8, False, [Region(0x1000, 0x5000, x=True)],
                              [ViewSection(".text", 0x1000, 0x5000, "code")])
    analysis = analyze(data, layout, forced_format="msvc")
    assert "section-match" not in {c.strategy for c in analysis.candidates}
    for candidate in analysis.candidates + (analysis.mapping,):
        assert parse_offset(f"{candidate.delta:+#x}") == candidate.delta
    assert not analysis.certain


def test_classes_come_from_every_contribution_whatever_the_order():
    """Contribution rows after the publics (or interleaved with them) still classify every public."""
    data = text([
        "  Address         Publics by Value              Rva+Base               Lib:Object",
        " 0002:00000010 late_data 0000000140002010 lib.obj",
        " Start         Length     Name   Class", " 0002:00000000 00000100H .data DATA",
        "  Address         Publics by Value              Rva+Base               Lib:Object",
        " 0001:00000020 late_label 0000000140001020 lib.obj",
        " Start         Length     Name   Class", " 0001:00000000 00000100H .text CODE",
    ])
    kinds = {s.name: s.kind for s in parse(data, "msvc").symbols}
    assert kinds == {"late_data": DATA, "late_label": LABEL}
