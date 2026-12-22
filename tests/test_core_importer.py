from __future__ import annotations

import hashlib

import pytest

from map_import.core.errors import AnalysisCancelled, LimitError, ParseError, UnsupportedFormat
from map_import.core.importer import AS_LISTED, AUTO, analyze, digest
from map_import.core.model import DATA, FUNCTION, LABEL
from map_import.core.plan import PlanOptions
from map_import.core.text import Limits

import layouts as L
import mapfixtures as F

REBASED = 0x7FF612340000


@pytest.mark.parametrize("data, layout, dialect, strategy, items", [
    (F.msvc_map(), L.pe(), "msvc", "none", 10),
    (F.msvc_map(), L.pe(REBASED), "msvc", "preferred-base", 10),
    (F.msvc_map(rva=False), L.pe(REBASED), "msvc", "none", 8),
    (F.gnu_ld_map(), L.pie(), "gnu-ld", "section-match", 12),
    (F.lld_map(), L.pie(), "lld", "section-match", 9),
    (F.armlink_map(), L.cortex_m(), "armlink", "none", 9),
    (F.iar_map(), L.cortex_m(), "iar", "none", 11),
    (F.ti_map(), L.ti(), "ti", "none", 7),
    (F.splat_symbols(), L.raw(), "splat", "none", 9),
    (F.dtk_symbols(), L.gamecube(), "dtk", "none", 8),
    (F.list_nm(), L.pie(), "list", "rva", 7),
    (F.list_ghidra(), L.pe(0x400000), "list", "none", 4),
    (F.list_project64(), L.raw(), "list", "none", 5),
])
def test_every_dialect_end_to_end(data, layout, dialect, strategy, items):
    analysis = analyze(data, layout, file_name="x")
    assert analysis.detection.dialect == dialect and analysis.mapping.strategy == strategy and analysis.certain
    assert len(analysis.plan.items) == items
    assert analysis.sha256 == hashlib.sha256(data).hexdigest() and analysis.request == AUTO


def test_thumb_functions_on_a_cortex_m_view():
    analysis = analyze(F.armlink_map(), L.cortex_m())
    by = {p.name: p for p in analysis.plan.items}
    assert by["main"].address == 0x08000210 and by["main"].thumb and by["main"].kind == FUNCTION
    assert not by["arm_isr"].thumb and by["SystemCoreClock"].kind == DATA and by["SystemCoreClock"].var_size == 4


def test_flash_only_view_reports_ram_symbols_outside():
    analysis = analyze(F.armlink_map(), L.cortex_m(ram=False))
    assert analysis.certain and analysis.plan.outside == 3
    assert {name for name, _address in analysis.plan.outside_examples} == {"SystemCoreClock", "local_buf",
                                                                          "empty_data"}


def test_lld_and_nm_thumb_functions_on_a_cortex_m_view():
    """lld maps and nm lists print the Thumb bit: their odd function addresses become Thumb functions."""
    lld = F.text(["     VMA      LMA     Size Align Out     In      Symbol",
                  " 8000000  8000000      200     4 .text",
                  " 8000000  8000000       40     4         main.o:(.text.main)",
                  " 8000000  8000000        0     1                 $t.0",
                  " 8000001  8000001       40     1                 main",
                  " 8000041  8000041       20     1                 helper",
                  "20000000 20000000       10     4 .data",
                  "20000000 20000000       10     4         main.o:(.data.counter)",
                  "20000001 20000001        4     1                 odd_counter"])
    analysis = analyze(lld, L.cortex_m())
    by = {p.name: (p.address, p.kind, p.thumb) for p in analysis.plan.items}
    assert by == {"main": (0x08000000, FUNCTION, True), "helper": (0x08000040, FUNCTION, True),
                  "odd_counter": (0x20000001, DATA, False)}
    nm = F.text(["08000001 T main", "08000041 t helper", "20000001 D odd_counter"])
    by = {p.name: (p.address, p.thumb) for p in analyze(nm, L.cortex_m()).plan.items}
    assert by == {"main": (0x08000000, True), "helper": (0x08000040, True), "odd_counter": (0x20000001, False)}


def test_symbol_exporter_maps_round_trip():
    analysis = analyze(F.symbol_exporter_map(), L.pe())
    assert analysis.detection.dialect == "msvc" and analysis.certain
    assert {p.name for p in analysis.plan.items} == {"__dos_header", "main", "counter", "helper_static"}
    assert analysis.plan.outside == 1 and analysis.plan.outside_examples == (("in_gap", 0x140003000),)
    assert analysis.parsed.stats.constants == 0


def test_flash_only_firmware_is_trusted_through_its_functions():
    table = [F.Sym(f"fn_{i}", 0x08000400 + 0x40 * i, "function", 0x20, ".text", thumb=True) for i in range(10)]
    table += [F.Sym(f"var_{i}", 0x20000000 + 0x10 * i, "data", 4, ".bss") for i in range(15)]
    analysis = analyze(F.armlink_map(tuple(table)), L.cortex_m(ram=False))
    assert analysis.mapping.strategy == "none" and analysis.mapping.inside < 0.5 and analysis.certain
    assert len(analysis.plan.items) == 10 and analysis.plan.outside == 15


def test_splat_overlays_and_types():
    analysis = analyze(F.splat_symbols(), L.raw())
    by = {p.name: p for p in analysis.plan.items}
    assert analysis.plan.overlay_conflicts == 1 and "func_ovl_a" not in by
    assert by["gCounter"].var_size == 4 and by["gCounter"].data_type == "s32"
    assert by["D_80012600"].var_size == 0x10 and by["plain_sym"].kind == LABEL  # unknown in a raw RWX view
    assert analysis.plan.outside == 1  # abs_sym at 0x10


def test_mapping_requests():
    rebased = L.pe(REBASED)
    listed = analyze(F.msvc_map(), rebased, mapping_request=AS_LISTED)
    assert listed.mapping.strategy == "none" and listed.certain and listed.plan.items == ()
    assert listed.plan.outside == 10
    manual = analyze(F.msvc_map(), rebased, mapping_request=REBASED - 0x140000000)
    assert manual.mapping.strategy == "manual" and manual.certain and len(manual.plan.items) == 10
    wrong = analyze(F.msvc_map(), rebased, mapping_request=-0x1000)
    assert wrong.certain and wrong.plan.items == ()


def test_uncertain_automatic_mapping():
    analysis = analyze(F.list_address_name(), L.pe())
    assert not analysis.certain and analysis.mapping.inside == 0.0 and analysis.plan.items == ()


def test_plan_options_reach_the_plan():
    analysis = analyze(F.msvc_map(), L.pe(), options=PlanOptions(include_local=False))
    assert analysis.plan.dropped_locals == 2


def test_forced_format():
    analysis = analyze(F.list_nm(), L.pie(), forced_format="list")
    assert analysis.detection.evidence == ("chosen in the Format setting",) and analysis.detection.score == 0.0
    with pytest.raises(ParseError, match="No symbols were found in this Microsoft LINK /MAP"):
        analyze(F.list_nm(), L.pie(), forced_format="msvc")
    marked = F.list_nm() + b"# written next to an Open Watcom Linker build\n"
    with pytest.raises(UnsupportedFormat):
        analyze(marked, L.pie())
    assert len(analyze(marked, L.pie(), forced_format="list").plan.items) == 7  # forcing skips detection


def test_declined_and_unrecognized_input():
    with pytest.raises(UnsupportedFormat):
        analyze(F.WATCOM, L.pe())
    with pytest.raises(ParseError, match="empty or holds only whitespace"):
        analyze(b"", L.pe())
    with pytest.raises(ParseError, match="empty or holds only whitespace"):
        analyze(b"  \r\n\t\n", L.pe())
    with pytest.raises(ParseError, match="not a text file"):
        analyze(b"\x7fELF" + bytes(500), L.pe())
    with pytest.raises(ParseError, match="its lines are longer than 65536 characters"):
        analyze(b"a" * (256 * 1024), L.pe())
    with pytest.raises(ParseError, match="not a map or symbol list"):
        analyze(b"just some words\nand more\n", L.pe())


def test_limits():
    with pytest.raises(LimitError, match="larger than 10 bytes"):
        analyze(F.msvc_map(), L.pe(), limits=Limits(max_input_bytes=10))
    with pytest.raises(LimitError, match="more than 2 symbols"):
        analyze(F.msvc_map(), L.pe(), limits=Limits(max_symbols=2))
    with pytest.raises(LimitError, match="more than 5 lines"):
        analyze(F.msvc_map(), L.pe(), limits=Limits(max_lines=5))
    with pytest.raises(LimitError, match="more than 20 lines"):
        analyze(F.msvc_map(), L.pe(), limits=Limits(max_lines=20, detect_lines=10))


def test_cancellation_and_progress():
    with pytest.raises(AnalysisCancelled):
        analyze(F.msvc_map(), L.pe(), should_cancel=lambda: True)
    messages = []
    analyze(F.msvc_map(), L.pe(), progress=messages.append, should_cancel=lambda: False)
    assert messages[0] == "Hashing the file" and any(m.startswith("Reading the Microsoft LINK /MAP (") for m in messages)
    assert any(m.startswith("Mapping 10 symbols") for m in messages) and messages[-1] == "Planning 10 symbols"


def test_warnings_for_encodings_and_long_lines():
    latin = F.list_address_name().replace(b"osInitialize", b"os\xe9Initialize")
    analysis = analyze(latin, L.raw())
    assert "The file was read as latin-1." in analysis.warnings and analysis.plan.items[0].name == "os\u00e9Initialize"
    long_line = F.list_address_name() + b"x" * 200 + b"\n"
    analysis = analyze(long_line, L.raw(), limits=Limits(max_line_chars=100))
    assert any("1 lines longer than 100 characters" in w for w in analysis.warnings)
    utf16 = F.list_address_name().decode("utf-8").encode("utf-16")
    assert len(analyze(utf16, L.raw()).plan.items) == 3


def test_undecodable_bytes_after_the_sniff_window_are_reported():
    # A clean UTF-8 head longer than the 64 KiB sniff window, then a Latin-1 name: the file is read as UTF-8.
    head = b"# " + b"x" * 1000 + b"\n"
    late = head * 70 + F.list_address_name().replace(b"osInitialize", b"os\xe9Initialize")
    analysis = analyze(late, L.raw())
    assert not any("was read as" in w for w in analysis.warnings)
    assert "os\ufffdInitialize" in [item.name for item in analysis.plan.items]
    assert "1 undecodable byte sequences were replaced with U+FFFD (names that contain it differ from the file)." \
        in analysis.warnings
    clean = head * 70 + F.list_address_name().replace(b"osInitialize", "os\ufffdInitialize".encode("utf-8"))
    assert not any("U+FFFD" in w for w in analyze(clean, L.raw()).warnings)


def test_argument_checks():
    with pytest.raises(ValueError):
        analyze(F.msvc_map(), L.pe(), forced_format="cobol")
    with pytest.raises(TypeError):
        analyze(F.msvc_map(), L.pe(), mapping_request=True)
    with pytest.raises(ValueError):
        analyze(F.msvc_map(), L.pe(), mapping_request="upside-down")
    with pytest.raises(ValueError):
        analyze(F.msvc_map(), L.pe(), mapping_request=1 << 64)
    with pytest.raises(TypeError):
        analyze(memoryview(b"abcd").cast("H"), L.pe())


def test_digest_windows():
    data = bytes(range(256)) * 100
    assert digest(data, 7) == hashlib.sha256(data).hexdigest() == digest(memoryview(data), 1 << 20)
    with pytest.raises(AnalysisCancelled):
        digest(data, 7, lambda: True)
