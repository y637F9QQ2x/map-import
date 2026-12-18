"""Seeded mutation fuzzing: hostile input only ever raises the core's own errors.

CPU time depends on the machine, so the per-case and per-module CPU budgets
are asserted only with ``MAP_IMPORT_PERF=1``; by default every case still
runs and is checked functionally.

Every case runs the whole pipeline (``importer.analyze``) on a fixed layout
and, when it succeeds, renders both reports.  Two passes per reader: one
with format detection (mutations may move a file to another reader or stop
it at detection), and one with the format forced, which counts the inputs
each reader actually receives and requires at least 2000.  The symbol-list
reader also gets one seed per layout (``nm`` with kallsyms modules and
demangled names, ``nm -S``, n64sym, Ghidra, Project64), 2000 forced cases
each, and the layout vote must pick the seed's layout for most of them.
Mutations: bit flips, byte inserts and deletes, truncation, inflated numeric
fields, duplicated lines, 70,000 character lines, injected
NUL/CR/U+202E/U+FEFF/U+0085, a UTF-16 BOM, marker lines of other dialects,
and a pass with tiny limits.
"""

from __future__ import annotations

import os
import random
import re
import time
import unicodedata
from collections import Counter

import pytest

from map_import.core import importer, symlist
from map_import.core.errors import MapImportError
from map_import.core.importer import AS_LISTED, AUTO, analyze
from map_import.core.plan import Tally
from map_import.core.report import ReportContext, markdown_report, plaintext_report
from map_import.core.rebase import Region, ViewLayout, ViewSection
from map_import.core.text import Limits, parse_dec, parse_hex, parse_int, parse_offset, sniff_encoding
from map_import.core.model import split_signature
from map_import.core.detect import detect
from map_import.core.text import head_lines

import mapfixtures as F

ITERATIONS = 2000
MODULE_BUDGET = 120.0
CASE_BUDGET = 1.0
#: CPU-time budgets are machine-dependent, so they are asserted only with MAP_IMPORT_PERF=1 (as the README says).
PERF = os.environ.get("MAP_IMPORT_PERF") == "1"
SEEDS = {
    "msvc": F.msvc_map(), "gnu-ld": F.gnu_ld_map(), "lld": F.lld_map(), "armlink": F.armlink_map(),
    "iar": F.iar_map(), "ti": F.ti_map(), "splat": F.splat_symbols(), "dtk": F.dtk_symbols(),
    "list": F.list_nm(sizes=True) + F.list_project64(),
}
#: Seeds of the forced pass: the same maps, with IAR weak entries and the older lld layout as well.
FORCED_SEEDS = dict(SEEDS, iar=F.iar_map(weak_handlers=True), lld=F.lld_map() + F.lld_map(lma=False, width=8),
                    msvc=F.msvc_map() + F.symbol_exporter_map())
#: One seed per symbol-list layout.
LIST_SEEDS = {
    "nm": F.list_nm(kallsyms=True) + F.text(["0000000000001500 T ns::K::f(int) const",
                                             "0000000000001600 V vtable for ns::K",
                                             "ffffffff81000000 t do_one(int, long)\t[ext4]"]),
    "nm-size": F.list_nm(sizes=True),
    "address-name": F.list_address_name() + F.text(["80001300 Foo::bar(int) const", "80001400 gTable"]),
    "name-address": F.list_ghidra() + F.text(["helper ram:0x00401300 f", "other_label 00401400"]),
    "csv": F.list_project64() + F.text(["80012800,s16,gShort", "80012900,float,gRatio,with a comment"]),
}
MARKERS = [b"Publics by Value", b"Linker script and memory map", b"Image Symbol Table", b"*** ENTRY LIST",
           b"GLOBAL SYMBOLS: SORTED BY Symbol Address", b"             VMA              LMA     Size Align Out     "
           b"In      Symbol", b"Detailed map of segments", b"Linker generated symbols:", b"Watcom Linker",
           b"x = .text:0x10; // type:function", b"Preferred load address is ffffffffffffffff"]
INJECTIONS = [b"\x00", b"\r", "\u202e".encode("utf-8"), "\ufeff".encode("utf-8"), b"\x85", b"\xc2\x85", b"\t",
              b"\xff\xfe"]
BIG_NUMBERS = [b"0xFFFFFFFFFFFFFFFF", b"FFFFFFFFFFFFFFFF", b"0x" + b"f" * 17, b"9" * 21, b"1" * 40, b"0x" + b"0" * 38,
               b"size:0xFFFFFFFFFFFFFFFF", b"0x" + b"1" * 33, b"ffffffff'ffff", b"0x0"]
NUMBER = re.compile(rb"(?:0x)?[0-9A-Fa-f]{2,16}")
LAYOUT = ViewLayout.build(
    0, 1 << 32, 0x140000000, 8, True,
    [Region(0x1000, 0x5000, x=True), Region(0x08000000, 0x08010000, x=True), Region(0x20000000, 0x20005000, w=True),
     Region(0x80000000, 0x80800000, w=True, x=True), Region(0x140000000, 0x140005000, x=True)],
    [ViewSection(".text", 0x1000, 0x2000, "code"), ViewSection(".data", 0x4000, 0x5000, "rwdata")])
#: Every cap tiny, so that each one is hit; the input cap keeps 7-byte windows from turning megabytes of mutated
#: input into hundreds of thousands of windows.
TINY = Limits(max_input_bytes=32768, window=7, max_line_chars=64, max_lines=60, max_symbols=5, max_sections=3,
              max_name_chars=8, max_var_size=16, max_warnings=2, detect_lines=20, detect_bytes=600, sample=3)
#: CPU seconds spent by the tests of this module so far.
_SPENT = [0.0]


@pytest.fixture(autouse=True)
def _account_time():
    started = time.process_time()
    yield
    _SPENT[0] += time.process_time() - started


def mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        choice = rng.random()
        if not buf:
            buf += b"x"
        position = rng.randrange(len(buf))
        if choice < 0.15:
            buf[position] ^= 1 << rng.randrange(8)
        elif choice < 0.25:
            buf[position:position] = bytes([rng.randrange(256)])
        elif choice < 0.33:
            del buf[position:position + rng.randint(1, 16)]
        elif choice < 0.40:
            del buf[rng.randrange(len(buf)):]
        elif choice < 0.55:
            matches = list(NUMBER.finditer(bytes(buf)))
            if matches:
                match = rng.choice(matches)
                buf[match.start():match.end()] = rng.choice(BIG_NUMBERS)
        elif choice < 0.65:
            lines = bytes(buf).split(b"\n")
            index = rng.randrange(len(lines))
            lines[index:index] = [lines[index]] * rng.randint(1, 64)
            buf = bytearray(b"\n".join(lines))
        elif choice < 0.70:
            buf[position:position] = b"\n" + bytes([rng.choice(b"az09 ")]) * 70000 + b"\n"
        elif choice < 0.82:
            buf[position:position] = rng.choice(INJECTIONS)
        elif choice < 0.85:
            buf[0:0] = rng.choice((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf"))
        else:
            buf[position:position] = b"\n" + rng.choice(MARKERS) + b"\n"
    return bytes(buf)


def _bad_characters(text: str, allowed: str = "") -> bool:
    for char in text:
        if char not in allowed and unicodedata.category(char) in ("Cc", "Cf"):
            return True
    return False


def problems_of(analysis, limits: Limits) -> list:
    """Every broken invariant of a successful analysis (plain statements: one ``assert`` checks the list)."""
    problems = []
    parsed = analysis.parsed
    plan = analysis.plan
    if not parsed.symbols or not 0.0 <= analysis.mapping.inside <= 1.0 or not 0.0 <= analysis.mapping.code_ok <= 1.0:
        problems.append(("mapping", analysis.mapping))
    for symbol in parsed.symbols:
        if not symbol.name or len(symbol.name) > limits.max_name_chars or _bad_characters(symbol.name):
            problems.append(("name", symbol.name))
        if symbol.address is not None and not 0 <= symbol.address < 1 << 64:
            problems.append(("address", symbol))
        if symbol.size is not None and not 0 < symbol.size < 1 << 64:
            problems.append(("size", symbol))
    for item in plan.items:
        if not 0 <= item.address < 1 << 64 or not item.name or len(item.name) > limits.max_name_chars:
            problems.append(("planned", item))
        if item.var_size is not None and not 0 < item.var_size <= limits.max_var_size:
            problems.append(("variable", item))
        if item.kind not in ("function", "data", "label") or len(item.aliases) > 16:
            problems.append(("kind", item))
    if len(plan.items) + plan.aliases_total + plan.outside + plan.unresolved + plan.dropped_locals > \
            len(parsed.symbols):
        problems.append(("tally", plan))
    stats = parsed.stats
    if min(stats.lines, stats.skipped, stats.long_lines, stats.constants, stats.locals) < 0:
        problems.append(("stats", stats))
    if len(parsed.symbols) > limits.max_symbols or len(parsed.sections) > limits.max_sections or \
            len(parsed.warnings) > limits.max_warnings:
        problems.append(("caps", len(parsed.symbols), len(parsed.sections), len(parsed.warnings)))
    context = ReportContext("Symbol Map Import: fuzz", "fuzz.map", dry_run=True)
    if _bad_characters(markdown_report(analysis, Tally(), context), "\n"):
        problems.append(("markdown", None))
    if _bad_characters(plaintext_report(analysis, Tally(), context), "\n"):
        problems.append(("plaintext", None))
    return problems


def check(analysis, limits: Limits) -> None:
    problems = problems_of(analysis, limits)
    assert not problems, problems[:5]


def run_case(data: bytes, limits: Limits, request=AUTO, forced_format: str = "auto") -> bool:
    started = time.process_time()
    try:
        analysis = analyze(data, LAYOUT, file_name="fuzz.map", forced_format=forced_format, mapping_request=request,
                           limits=limits)
    except MapImportError:
        ok = False
    else:
        check(analysis, limits)
        ok = True
    elapsed = time.process_time() - started
    if PERF:
        assert elapsed < CASE_BUDGET, (elapsed, data[:200])
    return ok


@pytest.mark.parametrize("dialect", sorted(SEEDS))
def test_mutated_maps_raise_only_core_errors(dialect):
    rng = random.Random(f"map-import:{dialect}")
    seed = SEEDS[dialect]
    parsed = 0
    for index in range(ITERATIONS):
        data = mutate(rng, seed)
        limits = TINY if index % 10 == 0 else Limits()
        request = (AUTO, AS_LISTED, rng.randrange(-(1 << 40), 1 << 40))[index % 3]
        parsed += run_case(data, limits, request)
    assert parsed > ITERATIONS // 10, parsed  # most mutations still read as maps


@pytest.fixture
def parsers_reached(monkeypatch):
    """Counts, per dialect, the inputs that reached that reader (``importer.analyze`` asks ``parser_for`` once)."""
    counts: Counter = Counter()
    real = importer.parser_for

    def counting(dialect):
        counts[dialect] += 1
        return real(dialect)

    monkeypatch.setattr(importer, "parser_for", counting)
    return counts


def forced_run(dialect: str, seed: bytes, rng: random.Random, reached: Counter) -> int:
    """Mutated cases with the format forced until ``dialect``'s reader received ITERATIONS of them."""
    index = parsed = 0
    while reached[dialect] < ITERATIONS and index < 2 * ITERATIONS:
        data = mutate(rng, seed)
        limits = TINY if index % 10 == 0 else Limits()
        request = (AUTO, AS_LISTED, rng.randrange(-(1 << 40), 1 << 40))[index % 3]
        parsed += run_case(data, limits, request, forced_format=dialect)
        index += 1
    return parsed


@pytest.mark.parametrize("dialect", sorted(FORCED_SEEDS))
def test_every_reader_receives_2000_mutated_inputs(dialect, parsers_reached):
    parsed = forced_run(dialect, FORCED_SEEDS[dialect], random.Random(f"map-import:forced:{dialect}"),
                        parsers_reached)
    assert parsers_reached[dialect] >= ITERATIONS and set(parsers_reached) == {dialect}, parsers_reached
    assert parsed > ITERATIONS // 2, parsed  # most mutations still yield symbols


@pytest.mark.parametrize("shape", sorted(LIST_SEEDS))
def test_every_list_layout_receives_2000_mutated_inputs(shape, parsers_reached, monkeypatch):
    chosen: Counter = Counter()
    real_vote = symlist.vote

    def counting_vote(texts):
        result = real_vote(texts)
        chosen[result] += 1
        return result

    monkeypatch.setattr(symlist, "vote", counting_vote)
    assert symlist.vote(symlist_lines(LIST_SEEDS[shape])) == shape  # the unmutated seed is read in its layout
    chosen.clear()
    forced_run("list", LIST_SEEDS[shape], random.Random(f"map-import:list:{shape}"), parsers_reached)
    votes = sum(chosen.values())  # a cap (tiny limits) may stop a reader before it votes
    assert parsers_reached["list"] >= ITERATIONS and votes * 10 >= parsers_reached["list"] * 9, (votes, chosen)
    assert chosen[shape] * 4 >= votes * 3, chosen  # the layout vote holds for most mutations


#: GNU ``nm -S -C`` output (no size column for zero-size symbols, clone suffixes, demangled names with spaces) and a
#: list where most lines have no size column.
MIXED_NM_SEEDS = {
    "sized-majority": F.list_nm_mixed(),
    "unsized-majority": F.list_nm_mixed(F.NM_MIXED[:2] + tuple(row for row in F.NM_MIXED if row[1] is None) * 3),
}


@pytest.mark.parametrize("seed", sorted(MIXED_NM_SEEDS))
def test_mixed_nm_size_lists_receive_2000_mutated_inputs(seed, parsers_reached, monkeypatch):
    """Mutated ``nm -S`` lists that mix lines with and without the size column: the vote keeps choosing nm -S."""
    chosen: Counter = Counter()
    real_vote = symlist.vote

    def counting_vote(texts):
        result = real_vote(texts)
        chosen[result] += 1
        return result

    monkeypatch.setattr(symlist, "vote", counting_vote)
    data = MIXED_NM_SEEDS[seed]
    assert symlist.vote(symlist_lines(data)) == "nm-size"
    chosen.clear()
    forced_run("list", data, random.Random(f"map-import:list:mixed:{seed}"), parsers_reached)
    votes = sum(chosen.values())
    assert parsers_reached["list"] >= ITERATIONS and votes * 10 >= parsers_reached["list"] * 9, (votes, chosen)
    assert chosen["nm-size"] * 4 >= votes * 3, chosen


def symlist_lines(data: bytes) -> list:
    return data.decode("utf-8").splitlines()


def test_random_blobs_through_decoding_and_detection():
    rng = random.Random("map-import:blobs")
    for _ in range(ITERATIONS):
        blob = bytes(rng.randrange(256) for _ in range(rng.randint(0, 300)))
        if rng.random() < 0.5:
            blob = blob.replace(b"\x00", b" ")
        try:
            encoding = sniff_encoding(blob)
            detect(head_lines(blob, encoding))
        except MapImportError:
            pass
        run_case(blob, Limits())


def test_random_tokens_through_the_number_and_name_helpers():
    rng = random.Random("map-import:tokens")
    alphabet = "0123456789abcdefABCDEFxXhH+-_ ()<>:&,'\u0661\u00e9\x00"
    for _ in range(ITERATIONS):
        token = "".join(rng.choice(alphabet) for _ in range(rng.choice((0, 1, 3, 8, 17, 41, 200))))
        for function in (parse_hex, parse_dec, parse_int):
            value = function(token)
            assert value is None or 0 <= value < 10 ** 21
        try:
            offset = parse_offset(token)
        except MapImportError:
            pass
        else:
            assert -(1 << 64) < offset < 1 << 64
        short, full = split_signature(token)
        assert full == token and len(short) <= len(token)


def test_the_module_stays_within_its_time_budget():
    if PERF:
        assert _SPENT[0] < MODULE_BUDGET, _SPENT[0]
