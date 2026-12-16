from __future__ import annotations

import pytest

from map_import.core.errors import AnalysisCancelled
from map_import.core.model import DATA, FUNCTION, Collector, MapSymbol
from map_import.core.rebase import (AS_LISTED, AUTO, Mapping, Region, ViewLayout, ViewSection, candidates, choose,
                                    resolve, sample)
from map_import.core.text import Limits

from mapfixtures import gnu_ld_map, msvc_map, parse


def pe_layout(base=0x140000000, sections=True):
    regions = [Region(base, base + 0x1000), Region(base + 0x1000, base + 0x2000, x=True),
               Region(base + 0x2000, base + 0x3000), Region(base + 0x4000, base + 0x5000, w=True)]
    named = [ViewSection(".text", base + 0x1000, base + 0x2000, "code"),
             ViewSection(".rdata", base + 0x2000, base + 0x3000, "rodata"),
             ViewSection(".data", base + 0x4000, base + 0x5000, "rwdata")] if sections else []
    return ViewLayout.build(base, base + 0x5000, base, 8, False, regions, named)


def parsed_of(symbols, sections=(), preferred=None):
    collector = Collector("list", "Symbol list")
    collector.preferred_base = preferred
    for name, address, kind in symbols:
        collector.symbol(name, address, kind=kind)
    for name, start in sections:
        collector.section(name, start=start, size=0x100)
    return collector.finish()


def test_layout_build_sorts_and_validates():
    layout = ViewLayout.build(0, 0x100, None, 4, False, [Region(0x50, 0x60), Region(0, 0x10), Region(5, 5)],
                              [ViewSection("b", 0x50, 0x60), ViewSection("a", 0, 0x10), ViewSection("e", 9, 9)])
    assert [r.start for r in layout.regions] == [0, 0x50] and layout.starts == (0, 0x50)
    assert [s.name for s in layout.sections] == ["a", "b"] and layout.mask == 0xFFFFFFFF
    assert layout.region_at(0x55).start == 0x50 and layout.region_at(0x20) is None and layout.region_at(-1) is None
    assert layout.section_at(0x5) .name == "a" and layout.section_at(0x40) is None
    with pytest.raises(ValueError):
        ViewLayout.build(0, 1, None, 3, False, [])


def test_overlapping_regions_are_found():
    layout = ViewLayout.build(0, 0x1000, None, 8, False, [Region(0, 0x1000, x=True), Region(0x10, 0x20, w=True)])
    assert layout.region_at(0x500).x and layout.region_at(0x15).w


def test_sample_is_deterministic_and_spread():
    symbols = [MapSymbol(f"s{i}", i) for i in range(100)]
    assert sample(symbols, 200) == symbols
    picked = sample(symbols, 10)
    assert [s.address for s in picked] == list(range(0, 100, 10)) and picked == sample(symbols, 10)


def test_none_fits_an_unmoved_pe():
    parsed = parse(msvc_map(), "msvc")
    cands = candidates(parsed, pe_layout())
    assert [c.strategy for c in cands] == ["none"]
    mapping, certain = choose(cands)
    assert mapping.strategy == "none" and mapping.delta == 0 and certain
    assert mapping.inside == 1.0 and mapping.code_ok == 1.0 and mapping.sampled == len(parsed.symbols)


def test_preferred_base_fits_a_rebased_pe():
    parsed = parse(msvc_map(), "msvc")
    layout = pe_layout(0x7FF612340000)
    cands = candidates(parsed, layout)
    by = {c.strategy: c for c in cands}
    assert by["none"].inside == 0.0 and by["preferred-base"].delta == 0x7FF612340000 - 0x140000000
    assert by["preferred-base"].inside == 1.0
    mapping, certain = choose(cands)
    assert mapping.strategy == "preferred-base" and certain and "moved to the image base" in mapping.detail
    resolved, unresolved = resolve(parsed, mapping, layout)
    assert unresolved == 0 and {r.symbol.name: r.address for r in resolved}["main"] == 0x7FF612341140


def test_section_match_fits_a_pie():
    parsed = parse(gnu_ld_map(), "gnu-ld")
    base = 0x555555554000
    regions = [Region(base + 0x1000, base + 0x2000, x=True), Region(base + 0x2000, base + 0x3000),
               Region(base + 0x4000, base + 0x5000, w=True)]
    sections = [ViewSection(".text", base + 0x1000, base + 0x2000, "code"),
                ViewSection(".rodata", base + 0x2000, base + 0x3000, "rodata"),
                ViewSection(".data", base + 0x4010, base + 0x4015, "rwdata"),
                ViewSection(".bss", base + 0x4020, base + 0x4220, "rwdata")]
    layout = ViewLayout.build(base, base + 0x5000, base, 8, False, regions, sections)
    by = {c.strategy: c for c in candidates(parsed, layout)}
    assert by["section-match"].delta == base and "4 equally named sections agree" in by["section-match"].detail
    mapping, certain = choose(list(by.values()))
    assert mapping.strategy in ("section-match", "rva") and mapping.delta == base and certain


def test_rva_candidate_and_its_condition():
    layout = pe_layout(0x7FF600000000, sections=False)
    parsed = parsed_of([("a", 0x1100, FUNCTION), ("b", 0x4010, DATA)])
    by = {c.strategy: c for c in candidates(parsed, layout)}
    assert by["rva"].delta == 0x7FF600000000 and by["rva"].inside == 1.0
    assert choose(list(by.values()))[0].strategy == "rva"
    far = parsed_of([("a", 0x1100, FUNCTION), ("b", 0x900000, DATA)])
    assert "rva" not in {c.strategy for c in candidates(far, layout)}


def test_manual_and_as_listed_requests():
    parsed = parsed_of([("a", 0x1000, FUNCTION)])
    layout = pe_layout(0x140000000)
    cands = candidates(parsed, layout, manual=0x140000000)
    manual, certain = choose(cands, 0x140000000)
    assert manual.strategy == "manual" and certain and manual.inside == 1.0
    listed, certain = choose(cands, AS_LISTED)
    assert listed.strategy == "none" and certain and listed.inside == 0.0
    with pytest.raises(ValueError):
        choose(candidates(parsed, layout), 0x10)
    with pytest.raises(ValueError):
        choose(cands, "sideways")
    with pytest.raises(ValueError):
        choose([], AUTO)
    with pytest.raises(ValueError):
        choose(cands, True)


def test_uncertain_and_tie_rules():
    layout = pe_layout()
    parsed = parsed_of([("a", 0x900000, FUNCTION), ("b", 0x900020, DATA)])
    mapping, certain = choose(candidates(parsed, layout))
    assert mapping.strategy == "none" and not certain and mapping.inside == 0.0
    small = parsed_of([("a", 0x10, FUNCTION), ("b", 0x20, DATA)])  # small addresses also read as RVAs
    assert choose(candidates(small, layout))[0].strategy == "rva"
    tie = [Mapping("other", 5, 0.5, 0.0, 2, ""), Mapping("none", 0, 0.5, 0.0, 2, "")]
    assert choose(tie)[0].strategy == "none" and choose(tie)[1]
    assert Mapping("x", 0, 0.5, 1.0, 1, "").score == 0.75


def test_the_best_score_wins_when_its_functions_land_in_code():
    """9 functions in code and 11 data symbols elsewhere: 'none' places 45% but every function; 'rva' places 55%."""
    layout = ViewLayout.build(0x10000, 0x30000, 0x10000, 8, False,
                              [Region(0x10000, 0x11000, x=True), Region(0x21000, 0x30000, w=True)])
    symbols = [(f"f{i}", 0x10000 + 0x10 * i, FUNCTION) for i in range(9)]
    symbols += [(f"d{i}", 0x11000 + 0x100 * i, DATA) for i in range(11)]  # read as offsets: inside at +0x10000
    by = {c.strategy: c for c in candidates(parsed_of(symbols), layout)}
    assert (round(by["none"].inside, 2), by["none"].code_ok, by["none"].functions) == (0.45, 1.0, 9)
    assert (round(by["rva"].inside, 2), by["rva"].code_ok) == (0.55, 0.0)
    mapping, certain = choose(list(by.values()))
    assert mapping.strategy == "none" and certain


def test_a_mapping_that_places_half_is_used_when_the_best_score_is_not_trusted():
    weak = Mapping("none", 0, 0.45, 1.0, 20, "", 3)  # few functions: no code trust
    half = Mapping("rva", 5, 0.5, 0.0, 20, "")
    assert choose([weak, half]) == (half, True)
    assert choose([weak]) == (weak, False)


def test_a_flash_only_view_trusts_functions_in_code():
    """Firmware loaded without RAM: 20 flash functions and 30 RAM variables, 'none' is right."""
    layout = ViewLayout.build(0x08000000, 0x08010000, 0x08000000, 4, True, [Region(0x08000000, 0x08010000, x=True)])
    symbols = [(f"f{i}", 0x08000100 + 0x20 * i, FUNCTION) for i in range(20)]
    symbols += [(f"v{i}", 0x20000000 + 4 * i, DATA) for i in range(30)]
    mapping, certain = choose(candidates(parsed_of(symbols), layout))
    assert mapping.strategy == "none" and round(mapping.inside, 2) == 0.4 and certain
    few = parsed_of(symbols[:5] + symbols[20:])
    assert not choose(candidates(few, layout))[1]  # five functions are too few to trust on their own
    assert Mapping("x", 0, 0.1, 0.89, 1, "", 100).code_trusted is False
    assert Mapping("x", 0, 0.1, 0.9, 1, "", 8).code_trusted is True


def test_resolve_wraps_modulo_the_address_width_and_rejects_wide_addresses():
    layout = ViewLayout.build(0, 0x10000, 0, 4, False, [Region(0, 0x10000, x=True)])
    parsed = parsed_of([("low", 0x10, FUNCTION), ("wide", 0x1_0000_0010, FUNCTION)])
    cands = candidates(parsed, layout, manual=-0x20)
    mapping, _ = choose(cands, -0x20)
    resolved, _ = resolve(parsed, mapping, layout)
    assert [(r.symbol.name, r.address) for r in resolved] == [("low", 0xFFFFFFF0), ("wide", None)]


def test_locations_resolve_by_name_then_by_index():
    parsed = parse(msvc_map(rva=False), "msvc")
    layout = pe_layout(0x7FF612340000)
    cands = candidates(parsed, layout)
    mapping, certain = choose(cands)
    assert certain and mapping.inside == 1.0  # resolved through .text, .rdata and .data
    resolved, unresolved = resolve(parsed, mapping, layout)
    assert unresolved == 0
    assert {r.symbol.name: r.address for r in resolved}["zeroed"] == 0x7FF612344020
    renamed = ViewLayout.build(0x1000, 0x6000, 0x1000, 8, False, [Region(0x1000, 0x6000, x=True)],
                               [ViewSection("one", 0x2000, 0x3000), ViewSection("two", 0x3000, 0x4000),
                                ViewSection("three", 0x5000, 0x6000)])
    resolved, unresolved = resolve(parsed, choose(candidates(parsed, renamed))[0], renamed)
    assert unresolved == 0 and {r.symbol.name: r.address for r in resolved}["counter"] == 0x5010
    unmatched = ViewLayout.build(0x1000, 0x6000, 0x1000, 8, False, [Region(0x1000, 0x6000)],
                                 [ViewSection("only", 0x2000, 0x3000)])
    resolved, unresolved = resolve(parsed, choose(candidates(parsed, unmatched))[0], unmatched)
    assert resolved == () and unresolved == len(parsed.symbols)


def test_located_symbols_beyond_the_width_are_unmappable():
    collector = Collector("msvc", "Microsoft LINK /MAP")
    collector.section(".text", number=1, offset=0, size=0x10)
    collector.symbol("far", None, location=(1, 0xFFFFFFFF))
    parsed = collector.finish()
    layout = ViewLayout.build(0, 0x1000, 0, 4, False, [Region(0, 0x1000)], [ViewSection(".text", 0x10, 0x20)])
    resolved, _ = resolve(parsed, choose(candidates(parsed, layout))[0], layout)
    assert resolved[0].address is None


def test_resolve_and_sampling_poll_cancel():
    parsed = parsed_of([("a", 0x1000, FUNCTION)])
    layout = pe_layout()
    with pytest.raises(AnalysisCancelled):
        resolve(parsed, choose(candidates(parsed, layout))[0], layout, lambda: True)
    with pytest.raises(AnalysisCancelled, match="checking the address mappings"):
        candidates(parsed, layout, should_cancel=lambda: True)
    assert candidates(parsed, layout, should_cancel=lambda: False)[0].sampled == 1


def test_sample_limit_is_used():
    parsed = parsed_of([(f"s{i}", 0x140001000 + i, FUNCTION) for i in range(50)])
    cands = candidates(parsed, pe_layout(), limits=Limits(sample=7))
    assert cands[0].sampled == 7
