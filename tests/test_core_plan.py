from __future__ import annotations

import pytest

from map_import.core.errors import AnalysisCancelled
from map_import.core.model import DATA, FUNCTION, GLOBAL, LABEL, LOCAL, UNKNOWN, WEAK, MapSymbol
from map_import.core.plan import (KEPT_OUTCOMES, OUTCOMES, WRITE_OUTCOMES, Decision, Existing, PlanOptions,
                                  PlannedSymbol, Tally, build_plan, decide, kept_tag_text)
from map_import.core.rebase import Region, ResolvedSymbol, ViewLayout, ViewSection
from map_import.core.text import Limits

CODE = Region(0x1000, 0x2000, x=True)
RODATA = Region(0x2000, 0x3000)
RWDATA = Region(0x4000, 0x5000, w=True)
RWX = Region(0x8000, 0x9000, w=True, x=True)


def layout(thumb=False, sections=True):
    named = [ViewSection(".text", 0x1000, 0x1800, "code"), ViewSection(".rdata", 0x2000, 0x2800, "rodata"),
             ViewSection(".data", 0x4000, 0x4800, "rwdata"), ViewSection(".idata", 0x2800, 0x2900, "external"),
             ViewSection(".other", 0x4800, 0x4900, "default")] if sections else []
    return ViewLayout.build(0x1000, 0x9000, 0x1000, 4, thumb, [CODE, RODATA, RWDATA, RWX], named)


def item(name, address, kind=UNKNOWN, *, line=1, **fields):
    return ResolvedSymbol(address, MapSymbol(name, address, kind=kind, line=line, **fields))


def plan_of(*items, view=None, **kwargs):
    return build_plan(list(items), view or layout(), **kwargs)


def test_one_primary_per_address_by_priority():
    plan = plan_of(
        item("label_first", 0x1100, LABEL, line=1),
        item("the_function", 0x1100, FUNCTION, line=2),
        item("data_too", 0x1100, DATA, line=3),
        item("sized_local", 0x4000, DATA, size=4, binding=LOCAL, line=4),
        item("unsized_global", 0x4000, DATA, line=5),
        item("weak_one", 0x4100, DATA, binding=WEAK, line=6),
        item("global_one", 0x4100, DATA, line=7),
        item("dup", 0x4200, DATA, line=8), item("dup", 0x4200, DATA, line=9),
    )
    by = {p.address: p for p in plan.items}
    assert by[0x1100].name == "the_function" and by[0x1100].aliases == ("data_too", "label_first")
    assert by[0x4000].name == "sized_local" and by[0x4000].var_size == 4
    assert by[0x4100].name == "global_one" and by[0x4100].aliases == ("weak_one",)
    assert by[0x4200].aliases == ()
    assert plan.aliases_total == 4 and len(plan.alias_examples) == 3
    assert [p.address for p in plan.items] == sorted(by)


def test_alias_count_is_capped_per_address():
    plan = plan_of(*[item(f"n{i}", 0x1100, FUNCTION, line=i) for i in range(40)])
    assert len(plan.items[0].aliases) == 16 and plan.aliases_total == 39


@pytest.mark.parametrize("address, section, expected", [
    (0x1100, None, FUNCTION),   # code semantics
    (0x2100, None, DATA),       # read-only data semantics
    (0x4100, None, DATA),       # read/write data semantics
    (0x2850, None, LABEL),      # external semantics
    (0x4850, None, DATA),       # default semantics in a non-executable segment
    (0x1900, None, FUNCTION),   # no section: executable, not writable
    (0x2900, None, DATA),       # no section: not executable
    (0x8100, None, LABEL),      # read/write/execute
    (0x8100, ".text.x", FUNCTION),  # the map's own section name decides first
    (0x8100, ".bss", DATA),
])
def test_unknown_kinds_are_resolved(address, section, expected):
    plan = plan_of(item("x", address, UNKNOWN, section=section))
    assert plan.items[0].kind == expected


def test_unknown_kinds_without_view_sections():
    plan = plan_of(item("x", 0x1100), item("y", 0x4100), view=layout(sections=False))
    assert [p.kind for p in plan.items] == [FUNCTION, DATA]


def test_functions_outside_code_become_labels():
    plan = plan_of(item("f", 0x4100, FUNCTION), item("g", 0x8100, FUNCTION))
    assert [(p.name, p.kind) for p in plan.items] == [("f", LABEL), ("g", FUNCTION)] and plan.downgraded == 1


def test_variable_sizes():
    plan = plan_of(
        item("sized", 0x4000, DATA, size=0x10), item("scalar", 0x4020, DATA, data_type="u32"),
        item("string_without_size", 0x4040, DATA, data_type="string"),
        item("too_big", 0x4060, DATA, size=0x2000), item("crosses_the_end", 0x4FF0, DATA, size=0x20),
        item("over_the_cap", 0x2000, DATA, size=0x900), item("label_size", 0x2400, LABEL, size=8),
        limits=Limits(max_var_size=0x800))
    sizes = {p.name: p.var_size for p in plan.items}
    assert sizes == {"sized": 0x10, "scalar": 4, "string_without_size": None, "too_big": None,
                     "crosses_the_end": None, "over_the_cap": None, "label_size": None}


def test_thumb_needs_a_thumb_capable_view_and_a_function():
    items = [item("t", 0x1100, FUNCTION, thumb=True), item("d", 0x4000, DATA, thumb=True)]
    assert [p.thumb for p in plan_of(*items, view=layout(thumb=True)).items] == [True, False]
    assert [p.thumb for p in plan_of(*items).items] == [False, False]


def test_odd_function_addresses_are_thumb_on_thumb_capable_views():
    """lld maps and nm lists print the Thumb bit: an odd function address is a Thumb function at the even one."""
    items = [item("lld_fn", 0x1101, FUNCTION), item("in_code_unknown", 0x1201), item("odd_data", 0x4001, DATA),
             item("odd_fn_in_data", 0x4101, FUNCTION), item("even_fn", 0x1300, FUNCTION)]
    plan = plan_of(*items, view=layout(thumb=True))
    by = {p.name: (p.address, p.kind, p.thumb) for p in plan.items}
    assert by["lld_fn"] == (0x1100, FUNCTION, True) and by["in_code_unknown"] == (0x1200, FUNCTION, True)
    assert by["odd_data"] == (0x4001, DATA, False) and by["odd_fn_in_data"] == (0x4101, LABEL, False)
    assert by["even_fn"] == (0x1300, FUNCTION, False)
    assert {p.name: p.address for p in plan_of(*items).items}["lld_fn"] == 0x1101  # x86-like view: unchanged
    already = ResolvedSymbol(0x1101, MapSymbol("t", 0x1101, kind=FUNCTION, thumb=True))
    assert plan_of(already, view=layout(thumb=True)).items[0].address == 0x1101


def test_outside_locals_and_overlays():
    plan = plan_of(
        item("in", 0x1100, FUNCTION), ResolvedSymbol(None, MapSymbol("wide", 1 << 40)),
        item("gap", 0x3500, DATA), item("local", 0x1200, FUNCTION, binding=LOCAL),
        item("ovl_a", 0x1300, FUNCTION, overlay="segment:a"), item("ovl_b", 0x1300, FUNCTION, overlay="segment:b"),
        item("same_ovl_1", 0x1400, FUNCTION, overlay="rom:1", line=1),
        item("same_ovl_2", 0x1400, LABEL, overlay="rom:1", line=2),
        item("mixed", 0x1500, FUNCTION, overlay="rom:1"), item("plain", 0x1500, LABEL),
        options=PlanOptions(include_local=False))
    assert [p.name for p in plan.items] == ["in", "same_ovl_1", "mixed"]
    assert plan.outside == 2 and plan.outside_examples == (("wide", None), ("gap", 0x3500))
    assert plan.dropped_locals == 1 and plan.overlay_conflicts == 1
    assert plan.overlay_examples == ((0x1300, ("ovl_a", "ovl_b")),)
    with_locals = plan_of(item("local", 0x1200, FUNCTION, binding=LOCAL))
    assert with_locals.items[0].binding == LOCAL and with_locals.dropped_locals == 0


def test_signature_names_get_a_short_name():
    plan = plan_of(item("ns::K::f(int) const", 0x1100, FUNCTION))
    assert plan.items[0].short == "ns::K::f" and plan.items[0].name == "ns::K::f(int) const"


def test_plan_keeps_its_arguments():
    plan = build_plan([], layout(), unresolved=7)
    assert plan.items == () and plan.unresolved == 7


def test_planning_polls_cancel():
    with pytest.raises(AnalysisCancelled):
        build_plan([item("a", 0x1100, FUNCTION)], layout(), should_cancel=lambda: True)
    calls = []

    def second_phase():
        calls.append(1)
        return len(calls) > 1

    with pytest.raises(AnalysisCancelled):
        build_plan([item("a", 0x1100, FUNCTION)], layout(), should_cancel=second_phase)


def test_planning_polls_every_1024_symbols_then_every_1024_addresses():
    asked = []
    items = [item(f"f{index}", 0x1000 + index, FUNCTION, line=index) for index in range(3000)]
    items += [item("alias", 0x1000, LABEL, line=3000)]  # 3001 symbols, 3000 addresses
    plan = build_plan(items, layout(), should_cancel=lambda: asked.append(1) or False)
    assert len(plan.items) == 3000 and plan.aliases_total == 1 and len(asked) == 3 + 3


def planned(kind=FUNCTION, var_size=None, name="main", short=None):
    return PlannedSymbol(0x1000, name, short or name, kind, var_size, None, False, GLOBAL, "", (), 1)


@pytest.mark.parametrize("existing, options, outcome, function, variable, tag", [
    (Existing(), PlanOptions(), "name", True, False, False),
    (Existing("main", True, "function", True), PlanOptions(), "unchanged", False, False, False),
    (Existing("sub", True, "function"), PlanOptions(), "rename-auto", True, False, False),
    (Existing("sub", True, "function"), PlanOptions(replace_auto=False), "kept-auto", True, False, False),
    (Existing("mine", False, "function"), PlanOptions(), "kept-user", False, False, True),
    (Existing("mine", False, "function"), PlanOptions(tag_kept=False), "kept-user", False, False, False),
    (Existing("__imp_x", True, "import"), PlanOptions(), "kept-import", False, False, False),
    (Existing("raw", True, "function", names=("raw", "main")), PlanOptions(), "unchanged", True, False, False),
    (Existing(), PlanOptions(create_functions=False), "name", False, False, False),
])
def test_decide_for_functions(existing, options, outcome, function, variable, tag):
    assert decide(planned(), existing, options) == Decision(outcome, function, variable, tag)


def test_names_from_an_earlier_import_are_replaced():
    renamed = planned(name="main_renamed")
    earlier = Existing("main", False, "function", True, names=("main",), imported=True)
    assert decide(renamed, earlier) == Decision("rename-import", False, False, False)
    assert decide(planned(kind=DATA, var_size=4, name="x"), Existing("old", False, "data", imported=True)) == \
        Decision("rename-import", False, True, False)
    assert decide(renamed, Existing("main", False, "function", True, names=("main",))).outcome == "kept-user"
    assert decide(renamed, Existing("main", True, "function", imported=True)).outcome == "rename-auto"
    assert decide(planned(), earlier).outcome == "unchanged"


def test_kept_names_are_tagged_once():
    item_ = planned(name="main")
    mine = Existing("my_main", False, "function", True, names=("my_main",))
    text = kept_tag_text(item_, mine)
    assert text == "map name: main (kept: my_main)"
    assert decide(item_, mine).tag
    tagged = Existing("my_main", False, "function", True, names=("my_main",), kept_tags=(text,))
    assert decide(item_, tagged) == Decision("kept-user", False, False, False)
    other = Existing("my_main", False, "function", True, kept_tags=("map name: older (kept: my_main)",))
    assert decide(item_, other).tag  # the map names it differently now: a new tag
    long_name = planned(name="n" * 3000)
    long_text = kept_tag_text(long_name, mine)
    assert len(long_text) == 1024 + 3 and long_text.endswith("...")
    assert kept_tag_text(planned(name="a\x00b\u202e"), Existing("c\nd")) == "map name: ab (kept: cd)"


def test_decide_for_data_and_platformless_views():
    data = planned(DATA, var_size=4, name="counter")
    assert decide(data, Existing()) == Decision("name", False, True, False)
    assert decide(data, Existing(has_variable=True)).define_variable is False
    assert decide(data, Existing(), PlanOptions(define_variables=False)).define_variable is False
    assert decide(planned(DATA, var_size=None), Existing()).define_variable is False
    assert decide(planned(), Existing(), functions_possible=False).create_function is False
    short = planned(name="ns::f(int)", short="ns::f")
    assert decide(short, Existing("ns::f", True, "function", names=("ns::f",))).outcome == "unchanged"


def test_tally():
    tally = Tally()
    tally.add(planned(), Existing(), Decision("name"))
    tally.add(planned(name="b"), Existing("mine", False, "function"), Decision("kept-user", tag=True))
    tally.add(planned(name="c"), Existing("imp", True, "import"), Decision("kept-import"))
    assert tally.counts == {"name": 1, "rename-auto": 0, "rename-import": 0, "unchanged": 0, "kept-user": 1,
                            "kept-auto": 0, "kept-import": 1}
    assert tally.kept == [(0x1000, "b", "mine", "kept-user"), (0x1000, "c", "imp", "kept-import")]
    for index in range(300):
        tally.add(planned(name=f"k{index}"), Existing("x", True, "function"), Decision("kept-auto"))
    assert len(tally.kept) == 200 and tally.counts["kept-auto"] == 300
    assert set(KEPT_OUTCOMES) < set(OUTCOMES) and set(WRITE_OUTCOMES) < set(OUTCOMES)
    assert not set(KEPT_OUTCOMES) & set(WRITE_OUTCOMES)
