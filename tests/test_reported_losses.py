"""Changes and losses that are reported instead of passing silently: names whose control characters were removed,
alias rows cut at MAX_ALIASES, applied-name digests the capped record drops, a failed metadata store and an import
history that could not be read; and the Windows tool chain map layouts (lld-link /lldmap, mingw-w64 GNU ld)."""

from __future__ import annotations

import dataclasses

import binaryninja as bn
import pytest

from map_import import bn_adapter as adapter
from map_import import plugin
from map_import.core import report as report_module
from map_import.core.importer import analyze
from map_import.core.model import DATA, FUNCTION, LABEL, Collector, MapSymbol, Stats
from map_import.core.plan import Plan, Tally, build_plan
from map_import.core.rebase import Region, ResolvedSymbol, ViewLayout
from map_import.core.text import Limits
from map_import.core.report import (METADATA_FORMAT, ReportContext, encode_names, encode_names_counted,
                                    markdown_report, name_digest, plaintext_report, replaced_records)

import bnviews as V
import layouts as L
import mapfixtures as F


@pytest.fixture(autouse=True)
def _settings():
    plugin._register_settings()
    plugin._RUNNING.clear()
    yield
    plugin._RUNNING.clear()


@pytest.fixture
def write(tmp_path):
    def make(data: bytes, name: str = "app.map") -> str:
        path = tmp_path / name
        path.write_bytes(data)
        return str(path)
    return make


def context(**changes):
    return ReportContext("Symbol Map Import: x.map", "x.map", **changes)


def warnings():
    return [text for level, text, _logger in bn.LOG if level == "warn"]


# --------------------------------------------------------------------------- names with removed characters


def test_collector_counts_names_whose_characters_were_removed():
    collector = Collector("list", "List")
    assert collector.symbol("plain_name", 0x10)
    assert collector.symbol("  padded  ", 0x14)  # only trimmed: not a change of spelling
    assert collector.symbol("foo\x01bar", 0x18)
    assert collector.symbol("\x01 lead", 0x1C)
    assert collector.symbol("zero\u200bwidth", 0x20)
    assert not collector.symbol("\x01\x02", 0x24)  # nothing left: skipped, not counted
    parsed = collector.finish()
    assert [s.name for s in parsed.symbols] == ["plain_name", "padded", "foobar", "lead", "zerowidth"]
    assert parsed.stats.cleaned_names == 3 and parsed.stats.truncated_names == 0 and parsed.stats.skipped == 1


def test_truncated_names_count_as_cleaned_only_when_characters_were_removed():
    limits = Limits(max_name_chars=8)
    collector = Collector("list", "List", limits)
    assert collector.symbol("abcdefghijkl", 0x10)  # cut only
    assert collector.symbol("ab\x01cdefghijkl", 0x14)  # cut and a character removed before the cut
    assert collector.symbol("abcdefghij\x01kl", 0x18)  # the removed character lies after the cut
    parsed = collector.finish()
    assert [s.name for s in parsed.symbols] == ["abcdefgh", "abcdefgh", "abcdefgh"]
    assert parsed.stats.truncated_names == 3 and parsed.stats.cleaned_names == 1


def test_removed_characters_count_at_the_ends_and_at_the_cut():
    limits = Limits(max_name_chars=8)
    collector = Collector("list", "List", limits)
    assert collector.symbol("abcdefgh\x01ijkl", 0x10)  # truncated; the removed character was examined at the cut
    assert collector.symbol("tail\u2028", 0x14)  # a line separator the trim removes
    assert collector.symbol("\x1flead", 0x18)  # a control character the trim removes
    assert collector.symbol("next\x85", 0x1C)
    assert collector.symbol("  spaced  ", 0x20)  # plain spaces: trimmed only, not counted
    assert collector.symbol("abcdefghijkl\u2028", 0x24)  # cut before the separator: not examined, not counted
    parsed = collector.finish()
    assert [s.name for s in parsed.symbols] == ["abcdefgh", "tail", "lead", "next", "spaced", "abcdefgh"]
    assert parsed.stats.cleaned_names == 4 and parsed.stats.truncated_names == 2


def test_stripped_drop_characters_are_all_the_whitespace_of_dropped_categories():
    from map_import.core import model
    import sys
    import unicodedata
    expected = {char for char in map(chr, range(sys.maxunicode + 1))
                if char.isspace() and unicodedata.category(char) in model._DROP_CATEGORIES}
    assert set(model._STRIPPED_DROPS) == expected


def test_stats_keep_their_positional_fields():
    stats = Stats(1, 2, 3, 4, 5, 6)
    assert stats.truncated_names == 6 and stats.cleaned_names == 0
    assert Stats(1, 2, 3, 4, 5, 6, 7).cleaned_names == 7


def test_report_states_names_with_removed_characters():
    clean = analyze(F.list_address_name(), L.raw())
    assert clean.parsed.stats.cleaned_names == 0
    markdown = markdown_report(clean, Tally(), context(dry_run=True))
    assert "control or format characters" not in markdown
    dirty = analyze(F.text(["80001000 first\x01name", "80001010 second\x7fname", "80001020 third"]), L.raw())
    assert dirty.parsed.stats.cleaned_names == 2
    markdown = markdown_report(dirty, Tally(), context(dry_run=True))
    assert "names shortened, 2 names with control or format characters removed |" in markdown
    assert "> 2 names in the file contained control or format characters, which were removed" in markdown
    plaintext = plaintext_report(dirty, Tally(), context(dry_run=True))
    assert "2 names with control or format characters removed" in plaintext


# --------------------------------------------------------------------------- alias rows


def _group(count, address=0x1100):
    return [ResolvedSymbol(address, MapSymbol(f"name_{index:02d}", address, kind=FUNCTION, line=1))
            for index in range(count)]


def _layout():
    return ViewLayout.build(0x1000, 0x3000, 0x1000, 4, False, [Region(0x1000, 0x2000, x=True)])


@pytest.mark.parametrize("count", [20, 1500])
def test_alias_rows_say_how_many_names_they_leave_out(count):
    plan = build_plan(_group(count), _layout())
    others = count - 1
    assert plan.alias_totals == (others,) and len(plan.alias_examples[0][2]) == 16
    analysis = analyze(F.list_address_name(), L.raw())
    analysis = _with_plan(analysis, plan)
    markdown = markdown_report(analysis, Tally(), context(dry_run=True))
    assert f"(+{others - 16} more)" in markdown
    assert f"(+{others - 16} more)" in plaintext_report(analysis, Tally(), context(dry_run=True))


def test_alias_overflow_marker_survives_long_names():
    address = 0x1100
    group = [ResolvedSymbol(address, MapSymbol(f"a_rather_long_function_name_{index:03d}", address, kind=FUNCTION,
                                               line=1)) for index in range(40)]
    plan = build_plan(group, _layout())
    assert plan.alias_totals == (39,) and sum(len(n) for n in plan.alias_examples[0][2]) > report_module.MAX_SHOWN
    analysis = _with_plan(analyze(F.list_address_name(), L.raw()), plan)
    markdown = markdown_report(analysis, Tally(), context(dry_run=True))
    plaintext = plaintext_report(analysis, Tally(), context(dry_run=True))
    assert "... (+23 more) |" in markdown
    assert "... (+23 more)" in plaintext
    cell = report_module._alias_cell(plan.alias_examples[0][2], 39)
    assert cell.endswith("... (+23 more)") and len(cell) <= report_module.MAX_SHOWN
    assert report_module.plain(cell, report_module.MAX_SHOWN) == cell


def test_alias_rows_without_overflow_or_totals_are_unchanged():
    plan = build_plan(_group(3), _layout())
    assert plan.alias_totals == (2,)
    analysis = _with_plan(analyze(F.list_address_name(), L.raw()), plan)
    markdown = markdown_report(analysis, Tally(), context(dry_run=True))
    assert "name\\_01, name\\_02 |" in markdown and "more)" not in markdown
    legacy = Plan(plan.items, aliases_total=2, alias_examples=plan.alias_examples)  # built without the totals
    assert legacy.alias_totals == ()
    markdown = markdown_report(_with_plan(analysis, legacy), Tally(), context(dry_run=True))
    assert "name\\_01, name\\_02 |" in markdown and "more)" not in markdown


def _with_plan(analysis, plan):
    return dataclasses.replace(analysis, plan=plan)


# --------------------------------------------------------------------------- applied-name digests


def test_encode_names_counted_reports_what_the_cap_drops(monkeypatch):
    old = frozenset(name_digest(address, "old") for address in range(10))
    new = [name_digest(address, "new") for address in range(3)]
    packed, dropped = encode_names_counted(old, new)
    assert dropped == 0 and len(packed) == 8 * 13
    monkeypatch.setattr(report_module, "MAX_NAME_DIGESTS", 4)
    packed, dropped = encode_names_counted(old, new)
    assert len(packed) == 32 and dropped == 9  # 3 new kept, 1 of 10 old kept
    gone = set(list(old)[:5])
    assert encode_names_counted(old, new, gone)[1] == 4  # 5 old remain, 1 fits
    many = [name_digest(address, "many") for address in range(9)]
    packed, dropped = encode_names_counted(old, many)
    assert len(packed) == 32 and dropped == 5 + 10
    assert encode_names_counted(frozenset(), ())[1] == 0
    assert encode_names(old, new) == encode_names_counted(old, new)[0]


def test_dropped_digests_are_logged_and_reported(monkeypatch, write):
    first = plugin.run_import(V.pe_x64(), write(F.msvc_map(), "v1.map"))
    assert "record of applied names" not in first["report"] and \
        not any("record of applied names" in t for t in warnings())
    monkeypatch.setattr(report_module, "MAX_NAME_DIGESTS", 4)
    view = V.pe_x64()
    second = plugin.run_import(view, write(F.msvc_map(), "v2.map"))
    assert second["applied"] and second["names"] == 10 and len(adapter.stored_names(view)) == 4
    assert any(t.startswith("6 entries of the record of applied names were dropped") for t in warnings())
    assert "> 6 entries of the record of applied names (of this or earlier imports) were dropped" in second["report"]
    # the count is of recorded digests, which may stand for names no longer applied: no "at least N names" claim
    assert "At least 6" not in second["report"] and "if still applied" in second["report"]


def test_dropped_digests_reach_the_apply_summary(monkeypatch):
    view = V.pe_x64()
    layout = adapter.layout_from_view(view)
    analysis = analyze(F.msvc_map(), layout)
    first = adapter.apply_plan(view, analysis, layout)
    assert first.names_untracked == 0 and first.names_store_error == ""
    monkeypatch.setattr(report_module, "MAX_NAME_DIGESTS", 4)
    summary = adapter.apply_plan(V.pe_x64(), analysis, layout)
    assert summary.applied and summary.names_untracked == 6 and summary.names_store_error == ""


# --------------------------------------------------------------------------- failed metadata stores


def test_a_failed_store_of_applied_names_is_a_warning_and_a_note(monkeypatch, write):
    view = V.pe_x64()
    real = type(view).store_metadata

    def store(self, key, value):
        if key == adapter.NAMES_KEY:
            raise RuntimeError("database is read-only")
        return real(self, key, value)

    monkeypatch.setattr(type(view), "store_metadata", store)
    result = plugin.run_import(view, write(F.msvc_map()))
    assert result["applied"]
    assert any("could not store the applied names: database is read-only" in t for t in warnings())
    assert "> The record of the names this import applied could not be stored (database is read-only)" \
        in result["report"]
    assert view.query_metadata(adapter.METADATA_KEY)["imports"]  # the history was still stored


def test_a_failed_store_of_the_history_is_a_warning_and_a_note(monkeypatch, write):
    view = V.pe_x64()
    real = type(view).store_metadata

    def store(self, key, value):
        if key == adapter.METADATA_KEY:
            raise RuntimeError("no room")
        return real(self, key, value)

    monkeypatch.setattr(type(view), "store_metadata", store)
    result = plugin.run_import(view, write(F.msvc_map()))
    assert result["applied"] and any("could not store metadata: no room" in t for t in warnings())
    assert "> The import history of this view could not be stored (see the log)." in result["report"]
    assert len(adapter.stored_names(view)) == 10


def test_a_preview_stores_nothing_and_notes_nothing(monkeypatch, write):
    view = V.pe_x64()
    monkeypatch.setattr(type(view), "store_metadata", lambda self, key, value: 1 / 0)
    result = plugin.run_import(view, write(F.msvc_map()), dry_run=True)
    assert not result["applied"] and "could not be stored" not in result["report"] and not warnings()


# --------------------------------------------------------------------------- unreadable import history


def test_replaced_records():
    current = {"format": METADATA_FORMAT, "version": 1, "imports": [{"sha256": "a" * 64, "file": "a.map"}]}
    assert replaced_records(None) is None and replaced_records(current) is None
    assert replaced_records({"format": METADATA_FORMAT, "version": 1, "imports": []}) is None
    assert replaced_records({"format": METADATA_FORMAT, "version": 99, "imports": [{}, {}, {}]}) == 3
    assert replaced_records({"format": "other", "imports": [1]}) == 1
    assert replaced_records({"format": METADATA_FORMAT, "version": 1, "imports": [7, "x"]}) == 2
    for junk in (5, "text", [], {}, {"format": METADATA_FORMAT, "version": 1, "imports": 3}):
        assert replaced_records(junk) == 0, junk


def test_an_unreadable_history_is_replaced_with_a_warning_and_a_note(write):
    view = V.pe_x64()
    view.store_metadata(adapter.METADATA_KEY, {"format": METADATA_FORMAT, "version": 2, "imports": [{}, {}]})
    result = plugin.run_import(view, write(F.msvc_map()))
    assert result["applied"]
    assert any("could not be read" in t and "2 records were dropped" in t for t in warnings())
    assert "2 earlier records were dropped" in result["report"]
    stored = view.query_metadata(adapter.METADATA_KEY)
    assert stored["version"] == 1 and len(stored["imports"]) == 1
    again = plugin.run_import(view, write(F.msvc_map()))
    assert "could not be read" not in again["report"]


def _failing_history_read(monkeypatch, view):
    real = type(view).query_metadata

    def query(self, key):
        if key == adapter.METADATA_KEY:
            raise RuntimeError("metadata is locked")
        return real(self, key)

    monkeypatch.setattr(type(view), "query_metadata", query)


def test_a_history_that_cannot_be_read_is_kept_with_a_warning_and_a_note(monkeypatch, write):
    view = V.pe_x64()
    history = {"format": METADATA_FORMAT, "version": 1, "imports": [{"sha256": "a" * 64, "file": "old.map"}]}
    view.store_metadata(adapter.METADATA_KEY, history)
    _failing_history_read(monkeypatch, view)
    result = plugin.run_import(view, write(F.msvc_map()))
    assert result["applied"]
    assert any("could not be read (metadata is locked)" in t and "not added" in t for t in warnings())
    assert "> The import history stored in this view could not be read (metadata is locked); it was kept" \
        in result["report"]
    assert view._metadata[adapter.METADATA_KEY] == history  # not overwritten


def test_store_record_refuses_to_overwrite_an_unreadable_history(monkeypatch):
    view = V.pe_x64()
    view.store_metadata(adapter.METADATA_KEY, {"format": "kept"})
    _failing_history_read(monkeypatch, view)
    state = adapter.stored_state(view)
    assert isinstance(state, adapter.UnreadableState) and state.error == "metadata is locked"
    assert not adapter.store_record(view, {"file": "a.map", "sha256": "a" * 64})
    assert view._metadata[adapter.METADATA_KEY] == {"format": "kept"}
    assert any("could not read the stored import history (metadata is locked)" in t for t in warnings())


def test_a_first_import_has_no_history_note(write):
    result = plugin.run_import(V.pe_x64(), write(F.msvc_map()))
    assert "could not be read" not in result["report"] and not any("could not be read" in t for t in warnings())


# --------------------------------------------------------------------------- Windows tool chain layouts


@pytest.mark.parametrize("base, delta", [(0x140000000, 0x140000000), (0x7FF612340000, 0x7FF612340000)])
def test_lld_link_lldmap_on_a_pe_view(base, delta):
    analysis = analyze(F.lld_link_map(), L.pe(base), file_name="prog.lldmap")
    assert analysis.detection.dialect == "lld" and analysis.certain
    assert analysis.mapping.strategy == "section-match" and analysis.mapping.delta == delta
    placed = {item.name: (item.address, item.kind) for item in analysis.plan.items}
    assert placed == {sym.name: (base + sym.address, sym.kind) for sym in F.PE_TABLE}
    sections = {s.name: s.section for s in analysis.parsed.symbols}
    assert sections["main"] == ".text$mn" and sections["banner"] == ".rdata" and sections["zeroed"] == ".bss"


@pytest.mark.parametrize("base, strategy", [(0x140000000, "none"), (0x7FF612340000, "section-match")])
def test_mingw_w64_map_on_a_pe_view(base, strategy):
    analysis = analyze(F.mingw_pe_map(), L.pe(base), file_name="prog.map")
    assert analysis.detection.dialect == "gnu-ld" and analysis.certain and analysis.mapping.strategy == strategy
    placed = {item.name: (item.address, item.kind) for item in analysis.plan.items}
    for sym in F.PE_TABLE:
        assert placed[sym.name] == (base + sym.address, sym.kind), sym.name
    assert placed["__image_base__"] == (base, LABEL)
    kinds = {s.name: s.kind for s in analysis.parsed.symbols}
    assert kinds["__imp_ExitProcess"] == DATA and kinds["main"] == FUNCTION
    assert analysis.plan.outside == 2  # the import table lies in no segment of this small view
