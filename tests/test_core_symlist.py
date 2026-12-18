from __future__ import annotations

import pytest

from map_import.core.detect import detect
from map_import.core.model import DATA, FUNCTION, GLOBAL, LABEL, LOCAL, UNKNOWN, WEAK
from map_import.core.symlist import SHAPES, VOTE_LINES, entry_mask, match_shape, vote
from map_import.core.text import Limits, head_lines

from mapfixtures import (NM_MIXED, list_address_name, list_ghidra, list_nm, list_nm_mixed, list_project64, parse,
                         rows, text)


@pytest.mark.parametrize("prefix", ["", "0x"])
def test_address_name(prefix):
    parsed = parse(list_address_name(prefix), "list")
    assert rows(parsed) == [("osInitialize", 0x80001000, UNKNOWN, None, False, GLOBAL),
                            ("osSendMesg", 0x80001234, UNKNOWN, None, False, GLOBAL),
                            ("gCounter", 0x80012340, UNKNOWN, None, False, GLOBAL)]
    assert parsed.stats.skipped == 1


NM_ROWS = [("main", 0x1140, FUNCTION, GLOBAL), ("helper_static", 0x11A0, FUNCTION, LOCAL),
           ("counter", 0x4010, DATA, GLOBAL), ("zeroed", 0x4020, DATA, GLOBAL), ("table", 0x2000, DATA, GLOBAL),
           ("weak_object", 0x4030, DATA, WEAK), ("weak_function", 0x1300, UNKNOWN, WEAK)]


def test_nm():
    parsed = parse(list_nm(), "list")
    assert [(s.name, s.address, s.kind, s.binding) for s in parsed.symbols] == NM_ROWS
    assert all(s.size is None for s in parsed.symbols)
    assert parsed.stats.constants == 1 and parsed.stats.skipped == 3  # N, the file header and U


def test_nm_with_sizes():
    parsed = parse(list_nm(sizes=True), "list")
    assert [(s.name, s.address, s.kind, s.binding) for s in parsed.symbols] == NM_ROWS
    assert [s.size for s in parsed.symbols] == [0x2A, 0x10, 4, 0x100, 0x40, 8, 0x10]


def test_kallsyms_module_suffix():
    parsed = parse(list_nm(kallsyms=True), "list")
    assert {s.name: s.origin for s in parsed.symbols}["helper_static"] == "ext4"


def test_ghidra_list():
    parsed = parse(list_ghidra(), "list")
    assert rows(parsed) == [("main", 0x401000, FUNCTION, None, False, GLOBAL),
                            ("counter", 0x404010, LABEL, None, False, GLOBAL),
                            ("label_only", 0x401200, LABEL, None, False, GLOBAL),
                            ("data_thing", 0x404020, LABEL, None, False, GLOBAL)]


def test_project64_sym():
    parsed = parse(list_project64(), "list")
    got = [(s.name, s.address, s.kind, s.size, s.data_type) for s in parsed.symbols]
    assert got == [("osInitialize", 0x80001000, FUNCTION, None, None), ("gCounter", 0x80012340, DATA, 4, "u32"),
                   ("gPosition", 0x80012400, DATA, 12, "f32"), ("gBlob", 0x80012500, DATA, None, None),
                   ("gTime", 0x80012600, DATA, 8, "f64")]
    assert parsed.stats.skipped == 1


@pytest.mark.parametrize("letter, kind, binding", [
    ("T", FUNCTION, GLOBAL), ("t", FUNCTION, LOCAL), ("D", DATA, GLOBAL), ("d", DATA, LOCAL), ("B", DATA, GLOBAL),
    ("b", DATA, LOCAL), ("R", DATA, GLOBAL), ("r", DATA, LOCAL), ("G", DATA, GLOBAL), ("g", DATA, LOCAL),
    ("S", DATA, GLOBAL), ("s", DATA, LOCAL), ("V", DATA, WEAK), ("v", DATA, WEAK), ("C", DATA, GLOBAL),
    # binutils decides c (small common, always global) and i (ifunc, any binding) before it upper-cases globals.
    ("c", DATA, GLOBAL), ("u", DATA, GLOBAL), ("W", UNKNOWN, WEAK), ("w", UNKNOWN, WEAK), ("i", UNKNOWN, GLOBAL),
    ("?", UNKNOWN, GLOBAL),
])
def test_nm_letters(letter, kind, binding):
    entry = match_shape("nm", f"1000 {letter} name")
    assert entry[2:6] == (kind, None, None, binding) and entry[7] == ""


@pytest.mark.parametrize("letter, reason", [("A", "constant"), ("a", "constant"), ("U", "skip"), ("N", "skip"),
                                            ("n", "skip"), ("-", "skip"), ("p", "skip")])
def test_nm_letters_that_are_not_imported(letter, reason):
    assert match_shape("nm", f"1000 {letter} name")[7] == reason


@pytest.mark.parametrize("shape, line", [
    ("csv", "80001000,code"), ("csv", "zz,code,name"), ("csv", "80001000,bogus,name"), ("csv", "80001000,code,"),
    ("csv", "80001000,code,two words"), ("nm-size", "1000 10 T"), ("nm-size", "1000 10 TT name"),
    ("nm-size", "zz 10 T name"), ("nm-size", "1000 zz T name"), ("nm-size", "1000 10 T name extra"),
    ("nm", "1000 T"), ("nm", "zz T name"), ("nm", "1000 X name"), ("address-name", "1000"),
    ("address-name", "zz name"), ("address-name", "1000h name"), ("name-address", "name"),
    ("name-address", "name 1000 x"), ("name-address", "name zz"),
])
def test_shapes_reject(shape, line):
    assert match_shape(shape, line) is None


def test_unknown_shape():
    with pytest.raises(ValueError):
        match_shape("bogus", "x")


def test_vote():
    assert vote(["# comment", "", "80001000 a", "80001004 b", "c 80001008"]) == "address-name"
    assert vote(["dead beef"]) == "address-name"  # a tie goes to the earlier shape
    assert vote(["nothing here fits at all", ""]) is None
    assert vote([]) is None
    assert set(SHAPES) == {"csv", "nm-size", "nm", "address-name", "name-address"}


def test_vote_reads_a_bounded_number_of_lines():
    lines = ["name 1000"] * (VOTE_LINES + 10) + ["1000 other"] * (VOTE_LINES + 100)
    assert vote(lines) == "name-address"


def test_parse_votes_on_a_bounded_head():
    data = text(["x 1000"] * (VOTE_LINES + 5) + ["2000 y"])
    parsed = parse(data, "list")
    assert len(parsed.symbols) == VOTE_LINES + 5 and parsed.stats.skipped == 1
    long_lines = text(["n%05d %s" % (i, "1" * 8) for i in range(10)] + ["q" * 600 + " 1000"] * 2000)
    assert len(parse(long_lines, "list").symbols) == 2010


def test_demangled_names_with_spaces_from_nm_c():
    data = text(["0000000000001140 T ns::K::f(int) const", "0000000000001180 T foo(int, char)",
                 "0000000000001200 T main", "0000000000002000 V vtable for ns::K",
                 "0000000000002040 V typeinfo for K", "ffffffff81000000 T do_one(int, long)\t[ext4]"])
    parsed = parse(data, "list")
    assert [(s.name, s.address, s.origin) for s in parsed.symbols] == [
        ("ns::K::f(int) const", 0x1140, ""), ("foo(int, char)", 0x1180, ""), ("main", 0x1200, ""),
        ("vtable for ns::K", 0x2000, ""), ("typeinfo for K", 0x2040, ""), ("do_one(int, long)", 0xFFFFFFFF81000000,
                                                                          "ext4")]
    assert parsed.stats.skipped == 0
    sized = parse(text(["0000000000001140 000000000000002a T ns::K::f(int) const"]), "list")
    assert [(s.name, s.size) for s in sized.symbols] == [("ns::K::f(int) const", 0x2A)]
    spaced = parse(text(["80001000 Foo::bar(int) const", "80001004 baz"]), "list")
    assert [s.name for s in spaced.symbols] == ["Foo::bar(int) const", "baz"]


@pytest.mark.parametrize("shape, line", [
    ("nm", "1000 T two plain words"), ("address-name", "a quick brown fox"), ("address-name", "1000 name [mod]"),
    ("nm-size", "1000 10 T some prose here"), ("nm", "1000 T  \t "), ("address-name", "1 (first) step"),
    ("address-name", "a note <with> brackets"), ("nm", "1000 T a (small) aside"),
])
def test_names_with_spaces_must_look_demangled(shape, line):
    assert match_shape(shape, line) is None


@pytest.mark.parametrize("name", ["ns::K::f(int) const", "foo(int, char)", "operator new(unsigned long)",
                                  "vtable for K", "typeinfo name for K", "std::map<int, int>",
                                  "f(int) const &", "g(void (*)(int))"])
def test_demangled_names_with_spaces_are_read_whole(name):
    assert match_shape("nm", f"1000 T {name}")[0] == name
    assert match_shape("address-name", f"1000 {name}")[0] == name


def test_bracketed_names_are_not_modules():
    assert match_shape("nm", "1000 D table[abi:cxx11]")[0] == "table[abi:cxx11]"
    assert match_shape("nm", "1000 D f(int)[x]y]")[0] == "f(int)[x]y]"


def test_padding_lines_are_not_buffered_for_the_vote():
    """Blank, comment and over-long lines before the vote finishes are counted as they arrive."""
    entries = ["80001000 a", "80001004 b"]
    data = text(entries + ["", "# comment"] * 3000 + ["x" * 50] + ["80001008 c"])
    parsed = parse(data, "list", Limits(max_line_chars=40))
    assert [s.name for s in parsed.symbols] == ["a", "b", "c"]
    assert parsed.stats.lines == 6004 and parsed.stats.long_lines == 1 and parsed.stats.skipped == 0


def test_lines_after_the_vote_window():
    entries = [f"{0x1000 + 4 * index:08x} s{index}" for index in range(VOTE_LINES)]
    data = text(entries + ["", "# comment", "x" * 50, "00009000 last"])
    parsed = parse(data, "list", Limits(max_line_chars=40))
    assert len(parsed.symbols) == VOTE_LINES + 1 and parsed.symbols[-1].name == "last"
    assert parsed.stats.long_lines == 1 and parsed.stats.skipped == 0 and parsed.stats.lines == VOTE_LINES + 4


def test_entry_mask():
    bodies = ["", "# c", "// c", "; c", "1000 main", "#", "x"]
    assert list(entry_mask(bodies)) == [False, False, False, False, True, False, True]
    assert list(entry_mask(iter(bodies))) == [False, False, False, False, True, False, True]


def test_batches_count_every_kind_of_line():
    """Entry, blank, comment, unreadable and over-long lines mixed across many batches of lines."""
    rows = []
    for index in range(1000):
        rows.append([f"{0x1000 + 4 * index:08x} s{index}", "", "  # note", "; note", "not a symbol here at all",
                     "x" * 50][index % 6])
    parsed = parse(text(rows), "list", Limits(max_line_chars=40))
    assert [s.name for s in parsed.symbols] == [f"s{index}" for index in range(0, 1000, 6)]
    assert [s.line for s in parsed.symbols] == list(range(1, 1001, 6))
    assert parsed.stats.lines == 1000 and parsed.stats.long_lines == 166 and parsed.stats.skipped == 166


MIXED_KINDS = {"B": (DATA, GLOBAL), "b": (DATA, LOCAL), "D": (DATA, GLOBAL), "R": (DATA, GLOBAL),
               "T": (FUNCTION, GLOBAL), "t": (FUNCTION, LOCAL), "V": (DATA, WEAK)}


@pytest.mark.parametrize("table", [
    NM_MIXED,  # more lines with a size than without
    NM_MIXED[:2] + tuple(row for row in NM_MIXED if row[1] is None) * 3,  # most lines without one (the old vote: nm)
    tuple(row for row in NM_MIXED if row[1] is not None) * 3 + ((0x1000, None, "T", "_init"),),  # a single one
])
def test_gnu_nm_s_lists_mix_lines_with_and_without_a_size(table):
    """GNU ``nm -S`` prints no size column for a symbol of size zero: both kinds of line are read, whichever wins."""
    data = list_nm_mixed(table)
    assert vote(data.decode("ascii").splitlines()) == "nm-size"
    parsed = parse(data, "list")
    expected = [(name, address, size, *MIXED_KINDS[letter]) for address, size, letter, name in table]
    assert [(s.name, s.address, s.size, s.kind, s.binding) for s in parsed.symbols] == expected
    assert parsed.stats.skipped == 0
    head = head_lines(data, "utf-8")
    assert detect(head).evidence == (f"{len(table)} of {len(table)} lines read as 'nm-size'",)


def test_lists_without_a_size_column_still_vote_nm():
    """Every nm line also reads as nm -S (without its size): nm -S wins only when some line has the size column."""
    plain = [line for line in list_nm().decode("ascii").splitlines()[1:] if not line.startswith(" ")]
    assert vote(plain) == "nm"
    assert vote(plain + ["0000000000001500 0000000000000010 T sized"]) == "nm-size"
    assert match_shape("nm-size", "0000000000001500 T unsized")[:4] == ("unsized", 0x1500, FUNCTION, None)


@pytest.mark.parametrize("shape, line, name", [
    ("nm", "00000000000011a0 t sq(int, int) [clone .constprop.0]", "sq(int, int) [clone .constprop.0]"),
    ("nm", "0000000000001200 t ns::work(int) [clone .cold]", "ns::work(int) [clone .cold]"),
    ("nm", "0000000000001300 t f(int) [clone .isra.0] [clone .cold]", "f(int) [clone .isra.0] [clone .cold]"),
    ("nm-size", "00000000000011a0 0000000000000020 t sq(int, int) [clone .constprop.0]",
     "sq(int, int) [clone .constprop.0]"),
    ("nm-size", "0000000000001300 t f(int) [clone .isra.0] [clone .cold]", "f(int) [clone .isra.0] [clone .cold]"),
    ("address-name", "11a0 sq(int, int) [clone .constprop.0]", "sq(int, int) [clone .constprop.0]"),
])
def test_gcc_clone_suffixes_stay_part_of_the_name(shape, line, name):
    """``[clone .cold]`` after a demangled name is not a kallsyms module: the clone keeps its own, distinct name."""
    entry = match_shape(shape, line)
    assert entry is not None and entry[0] == name and entry[6] == ""


def test_kallsyms_modules_after_clone_suffixes():
    entry = match_shape("nm", "ffffffff81000000 t do_one(int) [clone .cold]\t[ext4]")
    assert (entry[0], entry[6]) == ("do_one(int) [clone .cold]", "ext4")
    assert match_shape("nm", "ffffffff81000000 t helper [nvidia_drm]")[6] == "nvidia_drm"
    assert match_shape("nm", "ffffffff81000000 t helper [snd-hda.core]")[6] == "snd-hda.core"
    for line in ("1000 T foo [clone .cold]", "1000 T f(int) [clone ]", "1000 T f(int) [clone .a]x]",
                 "1000 T two words [mod ule]"):
        assert match_shape("nm", line) is None, line


def test_many_stacked_clone_suffixes_are_read_in_one_pass():
    """A crafted name of thousands of clone suffixes (60,000 characters) is still read whole."""
    name = "f(int)" + " [clone .a]" * 5400
    assert match_shape("nm", f"1000 t {name}")[0] == name
    assert match_shape("nm", f"1000 t {name}x") is None  # not demangled once the suffixes do not end the line
    assert parse(text([f"1000 t {name}"] * 4), "list").stats.skipped == 0


def test_gnu_ifunc_and_small_common_symbols_are_global():
    """``nm -D`` of a C library lists ifunc exports with ``i``; ``c`` is a small common symbol, never local."""
    parsed = parse(text(["00000000000a2b60 i __memcmpeq@@GLIBC_2.35", "0000000000119460 i __memcpy_chk@@GLIBC_2.16",
                         "0000000000004020 c small_common", "0000000000001000 t local_fn"]), "list")
    assert [(s.name, s.binding) for s in parsed.symbols] == [
        ("__memcmpeq@@GLIBC_2.35", GLOBAL), ("__memcpy_chk@@GLIBC_2.16", GLOBAL), ("small_common", GLOBAL),
        ("local_fn", LOCAL)]
    assert parsed.stats.locals == 1


def test_nothing_fits():
    parsed = parse(text(["what is this", "no idea"]), "list")
    assert parsed.symbols == () and parsed.stats.skipped == 2
