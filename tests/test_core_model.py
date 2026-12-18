from __future__ import annotations

import unicodedata

import pytest

from map_import.core import model
from map_import.core.errors import AnalysisCancelled, LimitError
from map_import.core.model import (DATA, FUNCTION, GLOBAL, LABEL, LOCAL, MAX_DEMANGLE_CHARS, POLL_WORK, SECTION_CODE,
                                   SECTION_DATA, UNKNOWN, Collector, MapSection, MapSymbol, clean_name,
                                   demangle_candidate, is_mapping_symbol, kind_from_section, looks_demangled,
                                   looks_mangled, split_signature)
from map_import.core.text import Limits


@pytest.mark.parametrize("name, expected", [
    (".text", SECTION_CODE), (".text.main", SECTION_CODE), (".text$mn", SECTION_CODE), (".init", SECTION_CODE),
    (".fini", SECTION_CODE), (".plt", SECTION_CODE), (".plt.got", SECTION_CODE), ("ramfuncs", SECTION_CODE),
    (".TI.ramfunc", SECTION_CODE), (".iram0.text", SECTION_CODE), (".text:main", SECTION_CODE),
    (".data", SECTION_DATA), (".data.rel.ro", SECTION_DATA), (".bss.zeroed", SECTION_DATA),
    (".rodata.str1.1", SECTION_DATA), (".sdata", SECTION_DATA), (".sbss", SECTION_DATA), (".tdata", SECTION_DATA),
    (".tbss", SECTION_DATA), ("COMMON", SECTION_DATA), (".const", SECTION_DATA), (".cinit", SECTION_DATA),
    (".noinit_ram", SECTION_DATA), (".isr_vector", SECTION_DATA), (".ARM.exidx", SECTION_DATA),
    ("RESET", None), (".intvecs", None), ("", None), (None, None), ("i.SystemInit", None),
    (".init.data", SECTION_DATA), (".init.rodata", SECTION_DATA), (".init.text", SECTION_CODE),
    (".fini.data", SECTION_DATA), (".init.setup", SECTION_CODE), (".exit.data", SECTION_DATA),
    (".exit.text", SECTION_CODE), (".bss.text", SECTION_DATA), (".text.data", SECTION_CODE),
    (".init_array", SECTION_DATA), (".fini_array", SECTION_DATA),
])
def test_kind_from_section(name, expected):
    assert kind_from_section(name) == expected


def test_clean_name_strips_control_and_format_characters():
    assert clean_name("  main  ", 100) == ("main", False)
    assert clean_name("ma\x00in\u202e\u200b\x85x", 100) == ("mainx", False)
    assert clean_name("a\u2028b\ud800c", 100) == ("abc", False)
    assert clean_name("abcdef", 3) == ("abc", True)
    assert clean_name("ab\x01cdef", 3) == ("abc", True)
    assert clean_name("ns::f(int, char)", 100) == ("ns::f(int, char)", False)
    assert clean_name("\x01\x02", 10) == ("", False)


@pytest.mark.parametrize("filler", ["\x01", "\u200b"])
def test_clean_name_examines_a_bounded_prefix(monkeypatch, filler):
    """Dropped characters do not count toward the limit, so the scan is capped at limit * 4 + 16 characters."""
    calls = []

    class Counting:
        @staticmethod
        def category(char):
            calls.append(char)
            return unicodedata.category(char)

    monkeypatch.setattr(model, "unicodedata", Counting)
    assert clean_name(filler * 60000, 256) == ("", True)
    assert len(calls) == 256 * 4 + 16
    calls.clear()
    assert clean_name(".text." + filler * 30000 + "x" * 30000, 256) == (".text.", True)
    assert len(calls) == 256 * 4 + 16
    assert clean_name(filler * 100 + "abc", 256) == ("abc", False)  # within the examined prefix: nothing is lost
    assert clean_name("a" + filler * (256 * 4 + 15), 256) == ("a", False)


def test_shared_names_that_need_the_slow_scan_are_cleaned_once(monkeypatch):
    """A section or origin name that is not plain printable text (private-use or unassigned characters are kept,
    so a reader's cleaned copy still is not) is scanned once, not once per symbol that carries it."""
    calls = [0]

    class Counting:
        @staticmethod
        def category(char):
            calls[0] += 1
            return unicodedata.category(char)

    monkeypatch.setattr(model, "unicodedata", Counting)
    section = ".text." + "" * 200
    origin = "a.o" + "͸" * 200 + "\x01"
    collector = Collector("gnu-ld", "t")
    for index in range(5000):
        collector.symbol(f"s{index}", 0x1000 + index, section=section, origin=origin, overlay="rom:",
                         line=index + 1)
    collector.amend(0, section=section)
    parsed = collector.finish()
    assert calls[0] < 1000
    assert {(s.section, s.origin, s.overlay) for s in parsed.symbols} == {
        (section, "a.o" + "͸" * 200, "rom:")}
    assert collector.shared_name("  main  ", 10) == "main"  # plain printable text takes the fast path
    for index in range(model.SHARED_NAMES * 3):  # the memory of cleaned names stays bounded
        assert collector.shared_name(f"n{index}\x01", 16) == f"n{index}"
    assert len(collector._shared) <= model.SHARED_NAMES
    calls[0] = 0
    long_name = "" * 2000  # longer than limit * 4 + 16: not remembered, its scan bounded by clean_name
    assert collector.shared_name(long_name, 256) == "" * 256 == collector.shared_name(long_name, 256)
    assert calls[0] == 2 * 257 and (long_name, 256) not in collector._shared


@pytest.mark.parametrize("name, mangled", [
    ("?foo@@YAHH@Z", True), ("_Z3fooi", True), ("__Z3fooi", True), ("_RNvC3foo3bar", True), ("@foo$qv", True),
    ("$s4main3FooV", True), ("Foo__3Bar", True), ("main", False), ("__libc_start_main", False), ("_start", False),
])
def test_looks_mangled(name, mangled):
    assert looks_mangled(name) is mangled


@pytest.mark.parametrize("name, candidate", [
    ("?foo@@YAHH@Z", True), ("_ZN2ns1K1fEi", True), ("main", False),
    ("_Z1f" + "P" * 16 + "v", True), ("_Z1f" + "P" * 17 + "v", False),  # a run of 17 pointer qualifiers
    ("_Z1f" + "PK" * 200 + "v", False),  # alternating qualifiers: too many nesting characters
    ("?x@@" + "$" * 40, False), ("_Z" + ("abcdefgh" * 200)[:MAX_DEMANGLE_CHARS - 2], True),
    ("_Z3fooi" + "x" * 17, False),  # any character repeated 17 times
    ("_Z" + "ab" * MAX_DEMANGLE_CHARS, False),  # over the length cap
])
def test_demangle_candidate(name, candidate):
    assert demangle_candidate(name) is candidate


@pytest.mark.parametrize("name, mapping", [
    ("$a", True), ("$t", True), ("$d", True), ("$x", True), ("$d.1", True), ("$x.realdata", True), ("$s", False),
    ("$tfoo", False), ("main", False), ("a$d", False),
])
def test_is_mapping_symbol(name, mapping):
    assert is_mapping_symbol(name) is mapping


@pytest.mark.parametrize("name, demangled", [
    ("ns::f", True), ("f(int)", True), ("vtable for K", True), ("main", False), ("_ZN2ns1fEv", False),
])
def test_looks_demangled(name, demangled):
    assert looks_demangled(name) is demangled


@pytest.mark.parametrize("name, short", [
    ("ns::K::f(int) const", "ns::K::f"),
    ("ns::K::f(int)", "ns::K::f"),
    ("operator()(int)", "operator()"),
    ("S::operator()() const &", "S::operator()"),
    ("(anonymous namespace)::g()", "(anonymous namespace)::g"),
    ("std::vector<int>::push_back(int const&)", "std::vector<int>::push_back"),
    ("f(void (*)(int))", "f"),
    ("f() noexcept", "f"),
    ("(anonymous namespace)::Foo", "(anonymous namespace)::Foo"),
    ("S::operator()", "S::operator()"),
    ("plain", "plain"),
    ("broken)", "broken)"),
    ("unbalanced(int))", "unbalanced(int))"),
    ("(int)", "(int)"),
    ("f(int) volatile extra", "f(int) volatile extra"),
    ("x::(int)", "x::(int)"),
    ("operator&", "operator&"),
])
def test_split_signature(name, short):
    assert split_signature(name) == (short, name)


def test_split_signature_is_bounded():
    long_name = "f(" + "(" * 5000 + ")" * 5000 + ")"
    assert split_signature(long_name) == (long_name, long_name)
    assert split_signature("g(" + "int," * 10 + "int)", max_chars=10)[0].startswith("g(")


def make(limits=Limits()):
    return Collector("list", "Symbol list", limits)


def test_collector_builds_a_parsed_map():
    collector = make()
    collector.preferred_base = 0x400000
    collector.arm_target = True
    assert collector.line(1, "text") == "text" and collector.line(2, None) is None
    assert collector.symbol("main", 0x1000, kind=FUNCTION, size=0x10, section=".text", origin="main.o", line=1)
    assert collector.symbol("data", None, location=(1, 4), kind=DATA, binding=LOCAL, data_type="u32", line=2)
    assert not collector.symbol("\x01", 0x10)
    assert not collector.symbol("nowhere", None)
    assert not collector.symbol("too_big", 1 << 64)
    assert not collector.symbol("negative", -1)
    collector.symbol("odd", 0x20, size=0, data_type="Vec3f", overlay="rom:0x10")
    collector.symbol("weird_type", 0x30, data_type="not-a-type", section="\x01\x02", origin="\x00")
    collector.skip(2)
    collector.constant()
    assert collector.section(".text", start=0x1000, size=0x100)
    assert not collector.section("\x01")
    collector.section(".big", start=1 << 64, size=1 << 64)
    collector.warn("first")
    parsed = collector.finish()
    assert parsed.dialect == "list" and parsed.preferred_base == 0x400000 and parsed.arm_target
    assert [s.name for s in parsed.symbols] == ["main", "data", "odd", "weird_type"]
    assert parsed.symbols[0] == MapSymbol("main", 0x1000, None, FUNCTION, 0x10, ".text", False, None, GLOBAL, "main.o",
                                          None, 1)
    assert parsed.symbols[1].location == (1, 4) and parsed.symbols[1].data_type == "u32"
    assert parsed.symbols[2].size is None and parsed.symbols[2].data_type == "Vec3f"
    assert parsed.symbols[2].overlay == "rom:0x10"
    assert parsed.symbols[3].data_type is None and parsed.symbols[3].section is None
    assert parsed.symbols[3].origin == ""
    assert parsed.sections == (MapSection(".text", None, 0x1000, 0x100), MapSection(".big"))
    stats = parsed.stats
    assert (stats.lines, stats.long_lines, stats.skipped, stats.constants, stats.locals) == (2, 1, 6, 1, 1)
    assert parsed.warnings == ("first",) and parsed.warnings_dropped == 0
    assert collector.symbol_count == 4


def test_collector_caps():
    collector = make(Limits(max_symbols=2, max_sections=1, max_warnings=1, max_name_chars=4))
    collector.symbol("abcdefgh", 1)
    collector.symbol("b", 2)
    with pytest.raises(LimitError, match="more than 2 symbols"):
        collector.symbol("c", 3, line=9)
    collector.section("s1")
    with pytest.raises(LimitError, match="more than 1 sections"):
        collector.section("s2")
    collector.warn("one")
    collector.warn("two")
    parsed = collector.finish()
    assert parsed.symbols[0].name == "abcd" and parsed.stats.truncated_names == 1
    assert parsed.warnings == ("one",) and parsed.warnings_dropped == 1


def test_collector_rejects_programming_errors():
    with pytest.raises(ValueError):
        make().symbol("x", 1, kind="bogus")
    with pytest.raises(ValueError):
        make().symbol("x", 1, binding="bogus")


def test_lines_keep_the_highest_number_seen():
    collector = make()
    collector.line(10, None)
    collector.line(3, "early line handed over late")
    assert collector.lines == 10 and collector.long_lines == 1


def test_lines_read_in_batches_keep_the_highest_number_and_add_long_lines():
    collector = make()
    collector.lines_read(128, 2)
    collector.lines_read(64)
    collector.lines_read(256, 1)
    assert collector.lines == 256 and collector.long_lines == 3


def test_amend_settles_provisional_symbols():
    collector = make()
    collector.symbol("f", 0x1001, kind=UNKNOWN)
    collector.amend(0, address=0x1000, kind=FUNCTION, section=".text\x00", thumb=True)
    assert collector.symbol_at(0) == MapSymbol("f", 0x1000, None, FUNCTION, None, ".text", True)
    collector.amend(0)  # nothing to change
    collector.amend(0, section="\x01")
    assert collector.symbol_at(0).section is None
    with pytest.raises(ValueError):
        collector.amend(0, kind="bogus")
    with pytest.raises(ValueError):
        collector.amend(0, address=1 << 64)


def test_poll_asks_every_poll_work_units():
    asked = []
    collector = Collector("list", "Symbol list", Limits(), lambda: asked.append(1) or len(asked) > 1)
    for _ in range(POLL_WORK - 1):
        collector.poll()
    assert not asked
    collector.poll()
    assert len(asked) == 1
    with pytest.raises(AnalysisCancelled):
        collector.poll(POLL_WORK)
    make().poll(POLL_WORK)  # without a callback nothing is asked


def test_replace_sections_keeps_the_cap():
    collector = make(Limits(max_sections=2))
    collector.replace_sections([MapSection("a"), MapSection("b"), MapSection("c")])
    assert [s.name for s in collector.sections] == ["a", "b"]


def test_kind_constants():
    assert {FUNCTION, DATA, LABEL, UNKNOWN} == {"function", "data", "label", "unknown"}
