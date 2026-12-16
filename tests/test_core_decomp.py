from __future__ import annotations

import pytest

from map_import.core.decomp import LINE, attributes, split_line
from map_import.core.model import DATA, FUNCTION, GLOBAL, LABEL, LOCAL, UNKNOWN, WEAK

from mapfixtures import dtk_symbols, parse, splat_symbols, text


def test_splat_symbol_addrs():
    parsed = parse(splat_symbols(), "splat")
    got = [(s.name, s.address, s.kind, s.size, s.data_type, s.overlay) for s in parsed.symbols]
    assert got == [
        ("osSendMesg", 0x80001234, FUNCTION, None, None, None),
        ("gCounter", 0x80012340, DATA, 4, "s32", None),
        ("gTable", 0x80012400, DATA, 0x40, "u16", None),
        ("jtbl_80045678", 0x80045678, LABEL, None, None, "rom:0x45678"),
        ("func_ovl_a", 0x80400000, FUNCTION, None, None, "segment:ovl_a"),
        ("func_ovl_b", 0x80400000, FUNCTION, None, None, "segment:ovl_b"),
        ("gVec", 0x80012500, DATA, 0xC, "Vec3f", None),
        ("D_80012600", 0x80012600, DATA, 0x10, "string", None),
        ("plain_sym", 0x80001300, UNKNOWN, None, None, None),
        ("abs_sym", 0x10, LABEL, None, None, None),
        ("gPtr", 0x80012700, DATA, None, None, None),
        ("gOther", 0x80012710, UNKNOWN, None, None, None),
    ]
    assert parsed.stats.skipped == 2  # dead (ignore:true) and the line that is not a symbol


def test_splat_details():
    data = text(["a = 0x10; // type:func segment:main rom:0x100", "b = 16; // ignore", "c = 0x20; // size:junk",
                 "d = 0x" + "f" * 20 + ";", "e = 99999999999999999999999;", "f = 0x30; // type:float"])
    parsed = parse(data, "splat")
    got = [(s.name, s.address, s.kind, s.size, s.overlay, s.data_type) for s in parsed.symbols]
    assert got == [("a", 0x10, FUNCTION, None, "segment:main", None), ("c", 0x20, UNKNOWN, None, None, None),
                   ("f", 0x30, DATA, None, None, "f32")]
    assert parsed.stats.skipped == 3


def test_decomp_toolkit_symbols():
    parsed = parse(dtk_symbols(), "dtk")
    got = [(s.name, s.address, s.kind, s.size, s.section, s.binding, s.data_type) for s in parsed.symbols]
    assert got == [
        ("__start", 0x80003100, FUNCTION, 0x14C, ".init", GLOBAL, None),
        ("__init_hardware", 0x80003400, FUNCTION, 0x20, ".init", LOCAL, None),
        ("lbl_80005920", 0x80005920, DATA, 0x10, ".data", GLOBAL, "u32"),
        ("@1234", 0x80005678, DATA, 8, ".rodata", LOCAL, "f64"),
        ("_SDA_BASE_", 0x80006000, LABEL, None, ".sdata", GLOBAL, None),
        ("str_hello", 0x80005940, DATA, 0xC, ".data", GLOBAL, "string"),
        ("weak_thing", 0x80003600, FUNCTION, 8, ".text", WEAK, None),
        ("untyped", 0x80003700, UNKNOWN, None, ".text", GLOBAL, None),
    ]
    assert parsed.stats.constants == 1 and parsed.stats.skipped == 2 and parsed.stats.locals == 2


def test_attributes_and_grammar():
    assert attributes(" type:func size:0x10 flag TYPE:x :odd") == ({"type": "func", "size": "0x10"},
                                                                     ["flag", ":odd"])
    assert attributes(None) == ({}, [])
    many = " ".join(f"k{i}:v" for i in range(100))
    assert len(attributes(many)[0]) == 32
    assert split_line("  // comment") is None and split_line("# x") is None and split_line("") is None
    match = split_line("name = .text:0x10; // type:function")
    assert match.group("name") == "name" and match.group("section") == ".text" and match.group("addr") == "0x10"
    assert LINE.match("x = 0x10") is None and LINE.match("x == 0x10;") is None
    assert LINE.match("x = 0x10 ;  ").group("attrs") is None


@pytest.mark.parametrize("line", ["name = 0x10;", "name=16;", "a.b$c = 0x80001234; // type:func"])
def test_grammar_accepts(line):
    assert LINE.match(line) is not None
