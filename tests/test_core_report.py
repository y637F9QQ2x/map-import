from __future__ import annotations

import dataclasses

import pytest

from map_import.core import report as report_module
from map_import.core.importer import analyze
from map_import.core.plan import Tally
from map_import.core.report import (MAX_RECORDS, METADATA_FORMAT, METADATA_KEY, METADATA_VERSION, ReportContext,
                                    decode_names, encode_names, markdown_report, md_escape, merge_state, mismatch,
                                    name_digest, plain, plaintext_report, previous_import, state_record)

import layouts as L
import mapfixtures as F


@pytest.fixture(scope="module")
def analysis():
    return analyze(F.msvc_map(), L.pe(0x7FF612340000), file_name="app.map")


def context(**changes):
    return ReportContext("Symbol Map Import: app.map", "app.map", **changes)


def test_escaping():
    assert md_escape("a_b*c|d<e>`f`[g]#h\\") == "a\\_b\\*c\\|d\\<e\\>\\`f\\`\\[g\\]\\#h\\\\"
    assert md_escape("line\nbreak\x00\u202e") == "linebreak"
    assert md_escape("x" * 300).endswith("x...") and len(md_escape("x" * 300)) == 203
    assert plain("a\tb") == "ab" and plain("y" * 50, 10) == "y" * 10 + "..."
    assert plain(12) == "12"


def test_applied_report(analysis):
    tally = Tally()
    tally.counts["name"] = 10
    tally.names, tally.functions, tally.tags = 10, 4, 1
    tally.kept.append((0x7FF612341140, "main", "my_main", "kept-user"))
    tally.counts["kept-user"] = 1
    markdown = markdown_report(analysis, tally, context(applied=True))
    assert markdown.startswith("# Symbol Map Import: app.map\n\nImported 10 addresses from app.map")
    assert "| File | app.map |" in markdown and "| Format | Microsoft LINK /MAP (" in markdown
    assert "preferred\\-base" not in markdown and "preferred-base (preferred load address 0x140000000" in markdown
    assert "| Fit | 100.0% of 10 sampled symbols in the view" in markdown
    assert "| Preferred load address | 0x140000000 |" in markdown
    assert "## Changes" in markdown and "| Functions created | 4 |" in markdown and "| Tags added | 1 |" in markdown
    assert "## Kept names" in markdown and "| 0x7ff612341140 | main | my\\_main | user name |" in markdown
    assert "## Address mappings tried" not in markdown and "may not match" not in markdown
    plaintext = plaintext_report(analysis, tally, context(applied=True))
    assert plaintext.startswith("Symbol Map Import: app.map\n==========================")
    assert "Changes:\n  Named (no name before): 10" in plaintext and "Kept names:" in plaintext
    assert "0x7ff612341140 | main | my_main | user name" in plaintext


def test_preview_report(analysis):
    tally = Tally()
    tally.functions = 4
    markdown = markdown_report(analysis, tally, context(dry_run=True))
    assert "Preview only: nothing was changed." in markdown and "## Planned changes" in markdown
    assert "| Functions to create | 4 |" in markdown and "| Data variables to define | 0 |" in markdown
    assert "Planned changes:" in plaintext_report(analysis, tally, context(dry_run=True))


def test_refused_report_lists_the_candidates():
    uncertain = analyze(F.list_address_name(), L.pe())
    markdown = markdown_report(uncertain, Tally(), context(refused=True))
    assert "Nothing was changed: no address mapping fits well enough" in markdown
    assert "## Address mappings tried" in markdown and "| none | +0x0 | 0.0% | 0.0% | addresses as listed |" in markdown
    assert "Outside the view" in markdown and "add a segment for it" in markdown
    plaintext = plaintext_report(uncertain, Tally(), context(refused=True))
    assert "Address mappings tried:" in plaintext and "Strategy | Delta" in plaintext


def test_cancelled_reports(analysis):
    assert "every change of this run was undone" in markdown_report(analysis, Tally(),
                                                                     context(cancelled=True, reverted=True))
    assert "nothing was changed" in markdown_report(analysis, Tally(), context(cancelled=True))
    assert "the changes made so far are kept" in markdown_report(analysis, Tally(),
                                                                  context(cancelled=True, applied=True))


def test_mismatch_previous_and_notes(analysis):
    tally = Tally()
    tally.counts["rename-auto"], tally.counts["unchanged"] = 30, 11
    assert mismatch(tally)
    markdown = markdown_report(analysis, tally, context(applied=True, previous={"sha256": "x"},
                                                        notes=("A note.",)))
    assert "> 30 automatic names differ from the map and only 11 agree: the map may not match this build." in markdown
    assert "> This file was imported into this view before (same SHA-256)." in markdown and "> A note." in markdown
    for renamed, agreeing in ((30, 10), (10, 30), (11, 11), (500, 0)):
        tally.counts["rename-auto"], tally.counts["unchanged"] = renamed, agreeing
        assert not mismatch(tally), (renamed, agreeing)


def test_tables_are_capped_and_say_so():
    many = F.text([f"{0x90000000 + i:x} far_{i}" for i in range(120)] +
                  [f"{0x80001000 + 4 * i:x} near_{i}" for i in range(300)] +
                  ["80001000 alias_a", "80001000 alias_b"])
    analysis = analyze(many, L.raw())
    tally = Tally()
    for index in range(250):
        tally.kept.append((index, f"n{index}", "kept", "kept-import"))
    tally.counts["kept-import"] = 260
    markdown = markdown_report(analysis, tally, context(applied=True))
    assert "## Outside the view\n\nThe first 50 of 120 are listed." in markdown
    assert "## Kept names\n\nThe first 200 of 260 are listed." in markdown
    assert "## Several names at one address" in markdown and "alias\\_a, alias\\_b" in markdown
    assert "(first 50 of 120)" in plaintext_report(analysis, tally, context(applied=True))


def test_overlays_and_warnings_tables():
    analysis = analyze(F.splat_symbols().replace(b"gCounter", b"g\xe9Counter"), L.raw())
    markdown = markdown_report(analysis, Tally(), context(dry_run=True))
    assert "## Overlays (not applied)" in markdown and "func\\_ovl\\_a, func\\_ovl\\_b" in markdown
    assert "## Warnings" in markdown and "The file was read as latin-1." in markdown


def test_state_record(analysis):
    tally = Tally()
    tally.functions = 4
    record = state_record(analysis, tally, "C" + ":/secret/dir/app.map\x00", applied=True)
    assert record["file"] == "C" + ":/secret/dir/app.map" and record["sha256"] == analysis.sha256
    assert record["format"] == "msvc" and record["strategy"] == "preferred-base" and record["delta"].startswith("+0x")
    assert record["functions"] == 4 and record["applied"] is True and record["counts"]["name"] == 0
    assert METADATA_KEY == "map_import.state"


def test_merge_state_tolerates_bad_input(analysis):
    record = state_record(analysis, Tally(), "app.map", applied=True)
    for old in (None, 5, "text", [], {"format": "other"}, {"format": METADATA_FORMAT, "version": 99},
                {"format": METADATA_FORMAT, "version": True}, {"format": METADATA_FORMAT, "version": 1, "imports": 3}):
        merged = merge_state(old, record)
        assert merged == {"format": METADATA_FORMAT, "version": METADATA_VERSION, "imports": [record]}
    junk = {"format": METADATA_FORMAT, "version": 1,
            "imports": [7, {"sha256": "nothex"}, {"sha256": "a" * 64, "file": 3}, {"sha256": "A" * 64, "file": "x"},
                        {"sha256": "b" * 64, "file": "y" * 2000}, {"sha256": "c" * 64, "file": "kept"}]}
    merged = merge_state(junk, record)
    assert [r["file"] for r in merged["imports"]] == ["kept", "app.map"]


def test_merge_state_keeps_the_last_records(analysis):
    state = None
    for index in range(40):
        record = dict(state_record(analysis, Tally(), f"f{index}.map", applied=True))
        record["sha256"] = f"{index:064x}"
        state = merge_state(state, record)
    assert len(state["imports"]) == MAX_RECORDS and state["imports"][-1]["file"] == "f39.map"
    assert state["imports"][0]["file"] == f"f{40 - MAX_RECORDS}.map"
    assert previous_import(state, f"{39:064x}")["file"] == "f39.map"
    assert previous_import(state, f"{0:064x}") is None and previous_import(None, "x") is None
    huge = {"format": METADATA_FORMAT, "version": 1, "imports": [dict(state["imports"][0])] * 100000}
    assert len(merge_state(huge, state["imports"][-1])["imports"]) == MAX_RECORDS


def test_rename_import_outcome_is_reported(analysis):
    tally = Tally()
    tally.counts["rename-import"] = 3
    assert "| Names from an earlier import replaced | 3 |" in markdown_report(analysis, tally, context(applied=True))
    assert state_record(analysis, tally, "app.map", applied=True)["counts"]["rename-import"] == 3


def test_name_digests():
    first = name_digest(0x1000, "main")
    assert len(first) == 8 and first == name_digest(0x1000, "main")
    assert first != name_digest(0x1001, "main") and first != name_digest(0x1000, "main2")
    assert name_digest(-1, "x") == name_digest((1 << 64) - 1, "x") and len(name_digest(0, "\ud800")) == 8
    for bad in ((True, "x"), ("1", "x"), (1, b"x")):
        with pytest.raises(TypeError):
            name_digest(*bad)


def test_name_digests_round_trip_and_tolerate_bad_metadata():
    digests = {name_digest(address, "n") for address in range(100)}
    packed = encode_names(frozenset(), digests)
    assert len(packed) == 800 and decode_names(packed) == digests == decode_names(bytearray(packed))
    assert decode_names(packed + b"xyz") == digests  # a partial digest at the end is ignored
    for junk in (None, "text", 5, [b"12345678"], {}):
        assert decode_names(junk) == frozenset()
    old = name_digest(0x10, "old")
    new = name_digest(0x10, "new")
    updated = decode_names(encode_names(digests | {old}, [new, b"short"], {old}))
    assert new in updated and old not in updated and digests <= updated and b"short" not in updated
    assert encode_names(frozenset(), [new], {new}) == new  # a name written again is kept


def test_name_digests_are_capped(monkeypatch):
    monkeypatch.setattr(report_module, "MAX_NAME_DIGESTS", 4)
    old = {name_digest(address, "old") for address in range(10)}
    new = [name_digest(address, "new") for address in range(3)]
    kept = decode_names(encode_names(old, new))
    assert len(kept) == 4 and set(new) <= kept
    assert len(decode_names(encode_names(frozenset(), [name_digest(a, "x") for a in range(9)]))) == 4
    assert len(decode_names(b"".join(old))) == 4


def test_name_digests_round_trip_at_scale_without_sorting(monkeypatch):
    """200,000 kept and 50,000 new digests pack in chunks and in no particular order: nothing sorts the whole set."""

    def no_sorting(*_args, **_kwargs):
        raise AssertionError("encode_names sorts the digests")

    monkeypatch.setattr(report_module, "sorted", no_sorting, raising=False)
    kept = frozenset(name_digest(address, "kept") for address in range(200_000))
    new = [name_digest(address, "new") for address in range(50_000)]
    gone = set(list(kept)[:1000])
    packed = encode_names(kept, new, gone)
    assert len(packed) == 8 * (200_000 - 1000 + 50_000)
    assert decode_names(packed) == (kept - gone) | set(new)
    assert set(decode_names(packed[:8 * 50_000])) == set(new)  # the new digests come first
    monkeypatch.setattr(report_module, "_PACK_CHUNK", 7)  # chunk edges: 7 does not divide the count
    assert decode_names(encode_names(kept, new[:10], gone)) == (kept - gone) | set(new[:10])
    assert encode_names(frozenset(), ()) == b""


def test_name_digest_cap_keeps_new_digests_first(monkeypatch):
    monkeypatch.setattr(report_module, "MAX_NAME_DIGESTS", 5)
    old = frozenset(name_digest(address, "old") for address in range(100))
    new = [name_digest(address, "new") for address in range(3)]
    packed = encode_names(old, new + [b"bad", 5])
    assert len(packed) == 40 and set(decode_names(packed[:24])) == set(new) and decode_names(packed[24:]) <= old
    more = [name_digest(address, "more") for address in range(9)]
    assert decode_names(encode_names(old, more)) <= set(more) and len(encode_names(old, more)) == 40


def test_report_context_is_frozen():
    with pytest.raises(dataclasses.FrozenInstanceError):
        context().title = "x"
