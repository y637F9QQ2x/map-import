from __future__ import annotations

import pytest

from map_import.core import detect as detect_module
from map_import.core.detect import (CODEWARRIOR_POINTER, DELPHI_POINTER, DIALECTS, WATCOM_POINTER, X64DBG_POINTER,
                                    detect, parser_for, supported_text, title_of)
from map_import.core.errors import ParseError, UnsupportedFormat
from map_import.core.text import head_lines

import mapfixtures as F


def head(data):
    return head_lines(data, "utf-8")


@pytest.mark.parametrize("data, dialect", [
    (F.msvc_map(), "msvc"), (F.msvc_map(rva=False), "msvc"), (F.gnu_ld_map(), "gnu-ld"),
    (F.gnu_ld_map(width=8), "gnu-ld"), (F.lld_map(), "lld"), (F.lld_map(width=8, lma=False), "lld"),
    (F.armlink_map(), "armlink"), (F.iar_map(), "iar"), (F.iar_map(arm=False), "iar"), (F.ti_map(), "ti"),
    (F.ti_map(c2000=True), "ti"), (F.splat_symbols(), "splat"), (F.dtk_symbols(), "dtk"),
    (F.list_address_name(), "list"), (F.list_nm(), "list"), (F.list_nm(sizes=True), "list"),
    (F.list_ghidra(), "list"), (F.list_project64(), "list"),
])
def test_every_fixture_is_detected(data, dialect):
    found = detect(head(data))
    assert found.dialect == dialect and found.title == title_of(dialect) and found.evidence and found.score > 0


@pytest.mark.parametrize("data, dialect, pointer", [
    (F.DELPHI, "delphi", DELPHI_POINTER), (F.BORLAND, "delphi", DELPHI_POINTER),
    (F.CODEWARRIOR, "codewarrior", CODEWARRIOR_POINTER), (F.CODEWARRIOR_LINKER, "codewarrior", CODEWARRIOR_POINTER),
    (F.X64DBG, "x64dbg", X64DBG_POINTER), (F.WATCOM, "watcom", WATCOM_POINTER),
])
def test_declined_formats_point_elsewhere(data, dialect, pointer):
    with pytest.raises(UnsupportedFormat) as caught:
        detect(head(data))
    assert caught.value.dialect == dialect and caught.value.pointer == pointer and pointer in str(caught.value)


def test_an_msvc_map_that_mentions_publics_by_name_is_not_declined():
    data = F.msvc_map() + b"  Address         Publics by Name\n"
    assert detect(head(data)).dialect == "msvc"


def test_json_without_x64dbg_keys_is_not_declined_as_x64dbg():
    with pytest.raises(ParseError) as caught:
        detect(['{"module": "x"}'])
    assert not isinstance(caught.value, UnsupportedFormat)


def test_unrecognized_text_lists_the_supported_formats():
    with pytest.raises(ParseError, match="Supported: Microsoft LINK /MAP") as caught:
        detect(["hello world, this is", "just some prose", None])
    assert "Format setting" in str(caught.value) and not isinstance(caught.value, UnsupportedFormat)
    with pytest.raises(ParseError):
        detect([])
    with pytest.raises(ParseError):
        detect(["# only comments", "// here"])


def test_weak_markers_fall_back_to_the_line_grammar():
    lines = ["80001000 func_a", "80001004 func_b", "a note about an Execution Region"]
    assert detect(lines).dialect == "list"
    assert detect(["Timestamp is now", "x = 0x10;", "y = 0x20;"]).dialect == "splat"


def test_decomp_votes_need_half_of_the_lines():
    assert detect(["a = 0x10;", "junk junk junk", "b = 0x20; // scope:global", "c = .data:0x30;"]).dialect == "dtk"
    lines = ["a = 0x10;", "x y z", "p q r", "s t u v"]
    with pytest.raises(ParseError):
        detect(lines)


def test_lists_need_half_of_the_lines():
    with pytest.raises(ParseError):
        detect(["80001000 a", "x y z", "p q r w", "s t u v"])


@pytest.mark.parametrize("data, dialect", [
    (F.armlink_map(cross_references=4500), "armlink"),
    (F.armlink_map(cross_references=4500, component=False), "armlink"),
    (F.gnu_ld_map(archive_members=2100), "gnu-ld"),
    (F.gnu_ld_map(discarded=4500), "gnu-ld"),
])
def test_long_preambles_before_the_symbol_table(data, dialect):
    """The headings at the top of armlink and GNU ld maps decide when the symbol table is beyond the head."""
    lines = head(data)
    assert len(lines) == 4000 and not any("Image Symbol Table" in line or "Linker script and memory map" in line
                                          for line in lines if line)
    assert detect(lines).dialect == dialect


def test_marker_ties_prefer_the_earlier_dialect(monkeypatch):
    lines = ["Linker script and memory map", "Image Symbol Table"]
    assert detect(lines).dialect == "gnu-ld"


def test_parser_table():
    assert [d for d, _t in DIALECTS] == ["msvc", "gnu-ld", "lld", "armlink", "iar", "ti", "splat", "dtk", "list"]
    for dialect, _title in DIALECTS:
        assert callable(parser_for(dialect))
    with pytest.raises(ValueError):
        parser_for("nope")
    assert supported_text().startswith("Microsoft LINK /MAP, GNU ld -Map")
    assert detect_module.THRESHOLD == 3
