from __future__ import annotations

import binaryninja as bn
import pytest

from map_import import bn_adapter as adapter
from map_import.core.errors import AnalysisCancelled
from map_import.core.importer import analyze
from map_import.core.model import DATA, FUNCTION, GLOBAL, LABEL, LOCAL, WEAK
from map_import.core.plan import Existing, PlanOptions, PlannedSymbol
from map_import.core.report import METADATA_FORMAT, name_digest

import bnviews as V
import mapfixtures as F


def run(view, data, options=PlanOptions(), **kwargs):
    layout = adapter.layout_from_view(view)
    analysis = analyze(data, layout)
    return analysis, adapter.apply_plan(view, analysis, layout, options, **kwargs)


def planned(name="x", kind=DATA, var_size=4, data_type=None, address=0x1000, binding=GLOBAL):
    return PlannedSymbol(address, name, name, kind, var_size, data_type, False, binding, "", (), 1)


# --------------------------------------------------------------------------- helpers


def test_logging_and_ui_helpers(monkeypatch):
    adapter.log("info", "hello")
    assert bn.LOG[-1] == ("info", "hello", adapter.LOGGER_NAME)
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True
    monkeypatch.setattr(bn, "core_ui_enabled", lambda: 1 / 0)
    assert adapter.ui_enabled() is False
    monkeypatch.delattr(bn, "core_ui_enabled")
    assert adapter.ui_enabled() is False
    adapter.show_message("T", "x", error=True)
    adapter.show_message("T", "y", warning=True)
    adapter.show_message("T", "z")
    assert [m[3] for m in bn.MESSAGES] == [bn.MessageBoxIcon.ErrorIcon, bn.MessageBoxIcon.WarningIcon,
                                          bn.MessageBoxIcon.InformationIcon]
    view = V.pe_x64()
    adapter.show_report(view, "T", "md", "plain")
    adapter.show_report(None, "T2", "md", "plain")
    assert bn.REPORTS[0][0] is view and bn.REPORTS[1][0] is None


def test_texts_binary_ninja_cannot_encode_are_made_encodable(monkeypatch):
    """Binary Ninja encodes every string as strict UTF-8 (cstr): a lone surrogate, such as an undecodable file name
    quoted in an error message, is replaced instead of raising UnicodeEncodeError."""
    for name in ("log_error", "show_message_box"):
        def strict(*args, _real=getattr(bn, name)):
            for value in args:
                if isinstance(value, str):
                    value.encode("utf-8")
            return _real(*args)
        monkeypatch.setattr(bn, name, strict)
    adapter.log("error", "Could not open Steuerger\udce4t.map")
    adapter.show_message("T\udce4", "Steuerger\udce4t.map", error=True)
    assert bn.LOG[-1] == ("error", "Could not open Steuerger?t.map", adapter.LOGGER_NAME)
    assert bn.MESSAGES[-1][:2] == ("T?", "Steuerger?t.map")
    adapter.log("error", "plain ä text")
    assert bn.LOG[-1][1] == "plain ä text"


def test_layout_of_a_pe_view():
    layout = adapter.layout_from_view(V.pe_x64(V.PE_REBASED))
    assert layout.image_base == V.PE_REBASED and layout.address_size == 8 and not layout.thumb_capable
    assert [(r.start - V.PE_REBASED, r.r, r.w, r.x) for r in layout.regions] == [
        (0, True, False, False), (0x1000, True, False, True), (0x2000, True, False, False), (0x4000, True, True, False)]
    assert [(s.name, s.semantics) for s in layout.sections] == [(".text", "code"), (".rdata", "rodata"),
                                                                 (".data", "rwdata")]
    pie = adapter.layout_from_view(V.pie_elf())
    assert {s.name: s.semantics for s in pie.sections}[".extern"] == "external"


def test_layout_details(monkeypatch):
    assert adapter.layout_from_view(V.cortex_m()).thumb_capable
    assert adapter.layout_from_view(V.cortex_m(platform="armv7")).thumb_capable
    assert not adapter.layout_from_view(V.cortex_m(platform="aarch64")).thumb_capable
    blob = V.raw_blob(segments=False, platform=False)
    layout = adapter.layout_from_view(blob)
    assert [(r.start, r.end, r.w, r.x) for r in layout.regions] == [(blob.start, blob.end, True, True)]
    assert not layout.thumb_capable and layout.sections == ()
    view = V.pie_elf()
    view.arch = bn.Architecture("odd", 3)
    monkeypatch.setattr(type(view), "image_base", property(lambda self: None))
    layout = adapter.layout_from_view(view)
    assert layout.address_size == 8 and layout.image_base is None
    monkeypatch.delattr(bn, "SectionSemantics")
    assert {s.semantics for s in adapter.layout_from_view(V.pe_x64()).sections} == {"default"}


def test_read_existing():
    view = V.pe_x64()
    base = V.PE_PREFERRED
    assert adapter.read_existing(view, base + 0x1000) == Existing()
    view.add_fake_function(base + 0x1000)
    V.add_auto(view, bn.SymbolType.FunctionSymbol, base + 0x1000, "ns::f", "ns::f(int)", "_ZN2ns1fEi")
    existing = adapter.read_existing(view, base + 0x1000)
    assert existing.symbol_name == "_ZN2ns1fEi" and existing.symbol_auto and existing.symbol_class == "function"
    assert existing.has_function and set(existing.names) == {"_ZN2ns1fEi", "ns::f(int)", "ns::f"}
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, base + 0x4000, "mine"))
    view.define_auto_data_var(base + 0x4000, bn.Type.int(4))
    existing = adapter.read_existing(view, base + 0x4000)
    assert (existing.symbol_auto, existing.symbol_class, existing.has_variable) == (False, "data", True)
    classes = {bn.SymbolType.ImportAddressSymbol: "import", bn.SymbolType.ImportedFunctionSymbol: "import",
               bn.SymbolType.ImportedDataSymbol: "import", bn.SymbolType.ExternalSymbol: "import",
               bn.SymbolType.LocalLabelSymbol: "label", bn.SymbolType.LibraryFunctionSymbol: "function",
               bn.SymbolType.SymbolicFunctionSymbol: "function"}
    for offset, (kind, expected) in enumerate(classes.items()):
        V.add_auto(view, kind, base + 0x2000 + offset, f"s{offset}")
        assert adapter.read_existing(view, base + 0x2000 + offset).symbol_class == expected

    class Odd:
        type = 99
        name = "odd"
        auto = True

    view._auto_symbols[base + 0x3000] = Odd()
    assert adapter.read_existing(view, base + 0x3000).symbol_class == "other"


# --------------------------------------------------------------------------- names and types


def test_demangler(monkeypatch):
    view = V.pe_x64()
    bn.DEMANGLED["?foo@@YAHH@Z"] = "ns::foo"
    bn.DEMANGLED["?same@@"] = "?same@@"
    demangle = adapter.Demangler(view)
    assert demangle("?foo@@YAHH@Z") == ("ns::foo", "ns::foo") and demangle.count == 1
    assert demangle("plain") is None and demangle("?unknown@@") is None and demangle("?same@@") is None
    assert adapter.Demangler(view, enabled=False)("?foo@@YAHH@Z") is None
    monkeypatch.setattr(bn.DemanglerConfig, "for_binary_view", classmethod(lambda cls, v: 1 / 0))
    without_config = adapter.Demangler(view)
    assert without_config.config is None and without_config("?foo@@YAHH@Z") == ("ns::foo", "ns::foo")
    monkeypatch.setattr(bn, "demangle_any", lambda name, config=None: 1 / 0)
    failing = adapter.Demangler(view)
    for _ in range(adapter.Demangler.MAX_FAILURES):
        assert failing("?foo@@YAHH@Z") is None
    assert failing.call is None and any("switched off" in t for _l, t, _g in bn.LOG)
    monkeypatch.delattr(bn, "demangle_any")
    assert adapter.Demangler(view)("?foo@@YAHH@Z") is None
    monkeypatch.delattr(bn, "DemanglerConfig")
    monkeypatch.setattr(bn, "demangle_any", lambda name: bn.DemangleResult(None, bn.QualifiedName(["a", "b"])),
                        raising=False)
    assert adapter.Demangler(view)("?x@@") == ("a::b", "a::b")


@pytest.mark.parametrize("data_type, size, expected", [
    (None, 16, "uint8_t[0x10]"), ("u8", 1, "uint8_t"), ("s8", 3, "int8_t[0x3]"), ("u16", 2, "uint16_t"),
    ("s16", 8, "int16_t[0x4]"), ("u32", 4, "uint32_t"), ("s32", 6, "uint8_t[0x6]"), ("u64", 16, "uint64_t[0x2]"),
    ("s64", 8, "int64_t"), ("f32", 12, "float[0x3]"), ("f64", 8, "double"), ("char", 1, "char"),
    ("char", 5, "char[0x5]"), ("string", 7, "char[0x7]"), ("sjis", 4, "char[0x4]"), ("wstring", 6, "wchar16[0x3]"),
    ("wstring", 5, "uint8_t[0x5]"), ("Vec3f", 12, "uint8_t[0xc]"),
])
def test_data_types(data_type, size, expected):
    assert str(adapter.data_type(planned(var_size=size, data_type=data_type))) == expected


# --------------------------------------------------------------------------- applying


def test_import_into_a_rebased_pe():
    view = V.pe_x64(V.PE_REBASED)
    analysis, summary = run(view, F.msvc_map())
    tally = summary.tally
    assert summary.applied and not summary.cancelled and tally.errors == 0
    assert tally.counts["name"] == 10 and tally.names == 10 and tally.functions == 4
    main = view.get_symbol_at(V.PE_REBASED + 0x1140)
    assert (main.name, main.type, main.binding) == ("main", bn.SymbolType.FunctionSymbol, bn.SymbolBinding.GlobalBinding)
    helper = view.get_symbol_at(V.PE_REBASED + 0x11A0)
    assert helper.binding == bn.SymbolBinding.LocalBinding
    assert view.get_symbol_at(V.PE_REBASED + 0x4010).type == bn.SymbolType.DataSymbol
    image_base = view.get_symbol_at(V.PE_REBASED)
    assert image_base.name == "__ImageBase" and image_base.type == bn.SymbolType.DataSymbol  # a label outside code
    assert all(f.platform.name == "windows-x86_64" for f in view.functions) and len(view.functions) == 4
    assert view.undo_groups == 1 and view.bulk_blocks == 1 and view.analysis_updates == 1
    assert all(bulk for kind, _a, *rest in view.mutations if kind == "symbol" for bulk in rest)


def test_labels_in_code_and_weak_symbols():
    view = V.pie_elf()
    data = F.text(["0000000000001100 W weak_fn", "0000000000001104 t local_fn", "0000000000001108 ? mystery"])
    layout = adapter.layout_from_view(view)
    analysis = analyze(data, layout)
    adapter.apply_plan(view, analysis, layout)
    base = V.PIE_BASE
    assert view.get_symbol_at(base + 0x1100).binding == bn.SymbolBinding.WeakBinding
    assert view.get_symbol_at(base + 0x1104).binding == bn.SymbolBinding.LocalBinding
    item = PlannedSymbol(base + 0x1200, "label_here", "label_here", LABEL, None, None, False, WEAK, "", (), 1)
    writer = adapter._Writer(view, layout, adapter.Tally(), None, adapter.Demangler(view, False))
    writer.symbol(item)
    assert view.get_symbol_at(base + 0x1200).type == bn.SymbolType.LocalLabelSymbol


def test_data_variables_from_a_gnu_ld_map():
    view = V.pie_elf()
    _analysis, summary = run(view, F.gnu_ld_map())
    assert summary.tally.variables == 4
    assert str(view.get_data_var_at(V.PIE_BASE + 0x2000).type) == "uint8_t[0x40]"
    assert str(view.get_data_var_at(V.PIE_BASE + 0x4010).type) == "uint8_t[0x4]"
    assert view.get_data_var_at(V.PIE_BASE + 0x4020) is not None


def test_typed_variables_from_a_splat_list():
    view = V.raw_blob()
    _analysis, summary = run(view, F.splat_symbols())
    assert str(view.get_data_var_at(0x80012340).type) == "int32_t"
    assert str(view.get_data_var_at(0x80012400).type) == "uint16_t[0x20]"
    assert str(view.get_data_var_at(0x80012600).type) == "char[0x10]"
    assert summary.tally.functions == 1  # osSendMesg; the overlay pair is left alone


@pytest.mark.parametrize("platform", ["thumb2", "armv7"])
def test_thumb_functions_use_the_thumb_platform(platform):
    view = V.cortex_m(platform=platform)
    _analysis, summary = run(view, F.armlink_map())
    functions = {f.start: f.platform.name for f in view.functions}
    assert functions[0x08000210] == "thumb2" and functions[0x08000130] == "thumb2"
    assert functions[0x08000300] == platform  # ARM code stays on the view's platform
    assert summary.tally.functions == 5


def test_existing_names_are_respected():
    view = V.pe_x64()
    base = V.PE_PREFERRED
    view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, base + 0x1140, "my_main"))
    view.add_fake_function(base + 0x1140)
    V.add_auto(view, bn.SymbolType.FunctionSymbol, base + 0x1170, "sub_1170")
    V.add_auto(view, bn.SymbolType.ImportAddressSymbol, base + 0x2040, "__imp_GetProcAddress@kernel32")
    V.add_auto(view, bn.SymbolType.DataSymbol, base + 0x4010, "counter")
    view.define_auto_data_var(base + 0x4020, bn.Type.int(4))
    _analysis, summary = run(view, F.msvc_map())
    tally = summary.tally
    assert tally.counts == {"name": 6, "rename-auto": 1, "rename-import": 0, "unchanged": 1, "kept-user": 1,
                            "kept-auto": 0, "kept-import": 1}
    assert view.get_symbol_at(base + 0x1140).name == "my_main" and tally.tags == 1
    tag = view.tags[base + 0x1140][0]
    assert tag.type.name == adapter.TAG_TYPE and "map name: main (kept: my_main)" == tag.data and tag.user
    assert view.get_symbol_at(base + 0x1170).name == "compute_something"
    assert view.get_symbol_at(base + 0x2040).name == "__imp_GetProcAddress@kernel32"
    assert len(view.get_functions_at(base + 0x1140)) == 1 and str(view.get_data_var_at(base + 0x4020).type) == "int32_t"
    assert [kept[3] for kept in tally.kept] == ["kept-user", "kept-import"]


def test_automatic_names_can_be_kept_and_tags_reuse_their_type():
    view = V.pe_x64()
    base = V.PE_PREFERRED
    V.add_auto(view, bn.SymbolType.FunctionSymbol, base + 0x1170, "sub_1170")
    view.create_tag_type(adapter.TAG_TYPE, "x")
    view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, base + 0x1140, "my_main"))
    _analysis, summary = run(view, F.msvc_map(), PlanOptions(replace_auto=False))
    assert summary.tally.counts["kept-auto"] == 1 and view.get_symbol_at(base + 0x1170).name == "sub_1170"
    assert view.tag_types[adapter.TAG_TYPE].icon == "x" and summary.tally.tags == 1


def test_demangled_names_keep_the_raw_name():
    view = V.pe_x64()
    bn.DEMANGLED["?foo@@YAHH@Z"] = "ns::foo"
    data = F.msvc_map(extra_publics=[" 0001:00000100       ?foo@@YAHH@Z               0000000140001100 f   main.obj"])
    _analysis, summary = run(view, data)
    symbol = view.get_symbol_at(V.PE_PREFERRED + 0x1100)
    assert (symbol.short_name, symbol.full_name, symbol.raw_name) == ("ns::foo", "ns::foo", "?foo@@YAHH@Z")
    assert summary.demangled == 1
    _analysis, summary = run(V.pe_x64(), data, demangle=False)
    assert summary.demangled == 0


def test_dry_run_changes_nothing():
    view = V.pe_x64()
    view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, V.PE_PREFERRED + 0x1140, "my_main"))
    view.mutations.clear()
    _analysis, summary = run(view, F.msvc_map(), dry_run=True)
    assert view.mutations == [] and view.undo_groups == 0 and not summary.applied
    assert summary.tally.names == 9 and summary.tally.functions == 3 and summary.tally.tags == 1


def test_a_view_without_a_platform_gets_names_but_no_functions():
    view = V.pe_x64(platform=False)
    _analysis, summary = run(view, F.msvc_map())
    assert summary.no_platform and summary.tally.functions == 0 and view.functions == []
    assert view.get_symbol_at(V.PE_PREFERRED + 0x1140).name == "main"
    writer = adapter._Writer(view, adapter.layout_from_view(view), adapter.Tally(), None, adapter.Demangler(view))
    writer.function(planned(kind=FUNCTION))
    assert view.functions == []


def test_cancel_while_applying_reverts_everything():
    view = V.pe_x64()
    calls = []

    def cancelled():
        calls.append(1)
        return len(calls) > 1  # pass the comparison, stop in the first write pass

    _analysis, summary = run(view, F.msvc_map(), cancelled=cancelled)
    assert summary.cancelled and summary.reverted and not summary.applied
    assert view.get_symbol_at(V.PE_PREFERRED + 0x1140) is None and view.functions == [] and view.reverted == 1
    assert any("every change of this run was undone" in t for _l, t, _g in bn.LOG)


def test_cancel_while_reading_the_view_raises():
    with pytest.raises(AnalysisCancelled):
        run(V.pe_x64(), F.msvc_map(), cancelled=lambda: True)


def test_cancel_with_the_begin_commit_fallback(monkeypatch):
    view = V.pe_x64()
    monkeypatch.setattr(type(view), "undoable_transaction", None)
    calls = []

    def cancelled():
        calls.append(1)
        return len(calls) > 2  # stop in the second write pass, after the symbols

    _analysis, summary = run(view, F.msvc_map(), cancelled=cancelled)
    assert summary.cancelled and summary.reverted and view.get_symbol_at(V.PE_PREFERRED + 0x1140) is None
    plain = V.pe_x64()
    monkeypatch.setattr(type(plain), "revert_undo_actions", None)
    calls.clear()
    _analysis, summary = run(plain, F.msvc_map(), cancelled=cancelled)
    assert summary.cancelled and not summary.reverted and summary.applied
    assert plain.get_symbol_at(V.PE_PREFERRED + 0x1140).name == "main"
    assert any("the changes made so far are kept" in t for _l, t, _g in bn.LOG)


def test_without_undo_or_bulk_apis(monkeypatch):
    view = V.pe_x64()
    for name in ("undoable_transaction", "begin_undo_actions", "commit_undo_actions", "bulk_modify_symbols",
                 "update_analysis"):
        monkeypatch.setattr(type(view), name, None)
    _analysis, summary = run(view, F.msvc_map())
    assert summary.applied and view.get_symbol_at(V.PE_PREFERRED + 0x1140).name == "main"


def test_failing_writes_are_counted_and_the_batch_goes_on(monkeypatch):
    view = V.pe_x64()
    real = type(view).define_user_symbol

    def define(self, symbol):
        if symbol.raw_name == "counter":
            raise RuntimeError("refused")
        real(self, symbol)

    monkeypatch.setattr(type(view), "define_user_symbol", define)
    monkeypatch.setattr(type(view), "create_user_function", lambda self, addr, plat=None: 1 / 0)
    monkeypatch.setattr(type(view), "update_analysis", lambda self: 1 / 0)
    _analysis, summary = run(view, F.msvc_map())
    assert summary.applied and summary.tally.errors == 5 and summary.tally.names == 9
    assert view.get_symbol_at(V.PE_PREFERRED + 0x1140).name == "main"
    assert any("could not name" in t for _l, t, _g in bn.LOG)
    assert any("could not start analysis" in t for _l, t, _g in bn.LOG)


def test_more_than_twenty_errors_are_summarized(monkeypatch):
    view = V.raw_blob()
    monkeypatch.setattr(type(view), "define_user_data_var", lambda self, addr, var_type, name=None: 1 / 0)
    monkeypatch.setattr(type(view), "add_tag", lambda self, addr, tag, data, user=True: 1 / 0)
    data = F.text([f"{0x80100000 + 4 * i:x},u32,v{i}" for i in range(30)])
    _analysis, summary = run(view, data)
    assert summary.tally.errors == 30
    warnings = [t for level, t, _g in bn.LOG if level == "warn"]
    assert len([t for t in warnings if t.startswith("could not define data")]) == 20
    assert any("only the first 20 are logged" in t for t in warnings)
    writer = adapter._Writer(view, adapter.layout_from_view(view), adapter.Tally(), None, adapter.Demangler(view))
    writer.tag(planned(), Existing("mine"))
    assert writer.tally.errors == 1


def test_refused_functions_and_variables_are_errors_not_counts():
    """create_user_function returns None and define_user_data_var returns no variable when the core refuses."""
    view = V.pe_x64()
    layout = adapter.layout_from_view(view)
    writer = adapter._Writer(view, layout, adapter.Tally(), None, adapter.Demangler(view, False))
    unmapped = V.PE_PREFERRED + 0x3000  # the gap between .rdata and .data
    writer.function(planned(kind=FUNCTION, address=unmapped))
    writer.variable(planned(kind=DATA, var_size=4, address=unmapped))
    assert writer.tally.functions == 0 and writer.tally.variables == 0 and writer.tally.errors == 2
    assert view.functions == [] and view.get_data_var_at(unmapped) is None
    warnings = [t for level, t, _g in bn.LOG if level == "warn"]
    assert f"could not create a function at {unmapped:#x}" in warnings
    assert f"could not define data at {unmapped:#x}" in warnings
    writer.function(planned(kind=FUNCTION, address=V.PE_PREFERRED + 0x1000))
    writer.variable(planned(kind=DATA, var_size=4, address=V.PE_PREFERRED + 0x4000))
    assert writer.tally.functions == 1 and writer.tally.variables == 1 and writer.tally.errors == 2


def test_long_or_deeply_nested_names_never_reach_the_native_demangler(monkeypatch):
    seen = []
    monkeypatch.setattr(bn, "demangle_any", lambda name, config=None: seen.append(name))
    demangle = adapter.Demangler(V.pe_x64())
    for name in ("_Z" + "ab" * 600, "_Z1f" + "P" * 40 + "v", "?x@@" + "PEA" * 150, "_Z1f" + "PK" * 200 + "v"):
        assert demangle(name) is None
    assert seen == []
    assert demangle("_Z3fooi") is None and seen == ["_Z3fooi"]


def test_kept_name_tags_are_not_duplicated():
    view = V.pe_x64()
    base = V.PE_PREFERRED
    view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, base + 0x1140, "my_main"))
    _analysis, first = run(view, F.msvc_map())
    _analysis, second = run(view, F.msvc_map())
    _analysis, preview = run(view, F.msvc_map(), dry_run=True)
    assert first.tally.tags == 1 and second.tally.tags == 0 and preview.tally.tags == 0
    assert [tag.data for tag in view.get_tags_at(base + 0x1140)] == ["map name: main (kept: my_main)"]


def test_names_from_an_earlier_import_are_replaced_by_a_newer_map():
    view = V.pe_x64()
    base = V.PE_PREFERRED
    view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, base + 0x11A0, "mine"))
    _analysis, first = run(view, F.msvc_map())
    assert first.tally.counts["name"] == 9 and first.tally.counts["kept-user"] == 1
    newer = F.with_names(F.TABLE[:1], name="main_renamed") + F.TABLE[1:]
    _analysis, preview = run(view, F.msvc_map(newer), dry_run=True)
    assert preview.tally.counts["rename-import"] == 1 and preview.tally.names == 1
    _analysis, second = run(view, F.msvc_map(newer))
    tally = second.tally
    assert tally.counts["rename-import"] == 1 and tally.counts["kept-user"] == 1 and tally.names == 1
    assert tally.tags == 0 and view.get_symbol_at(base + 0x1140).name == "main_renamed"
    assert view.get_symbol_at(base + 0x11A0).name == "mine"  # the user's own name stays
    view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, base + 0x1140, "renamed_by_hand"))
    _analysis, third = run(view, F.msvc_map())
    assert third.tally.counts["kept-user"] == 2 and view.get_symbol_at(base + 0x1140).name == "renamed_by_hand"
    stored = adapter.stored_names(view)
    assert name_digest(base + 0x1140, "main_renamed") in stored and name_digest(base + 0x1140, "main") not in stored


def test_applied_names_are_undone_with_a_cancelled_run():
    view = V.pe_x64()
    calls = []

    def cancelled():
        calls.append(1)
        return len(calls) > 2

    run(view, F.msvc_map(), cancelled=cancelled)
    assert adapter.stored_names(view) == frozenset()
    with pytest.raises(KeyError):
        view.query_metadata(adapter.NAMES_KEY)


def test_applied_names_survive_bad_metadata(monkeypatch):
    view = V.pe_x64()
    view.store_metadata(adapter.NAMES_KEY, "not digests")
    assert adapter.stored_names(view) == frozenset()
    _analysis, summary = run(view, F.msvc_map())
    assert summary.tally.names == 10 and len(adapter.stored_names(view)) == 10
    monkeypatch.setattr(type(view), "query_metadata", None)
    assert adapter.stored_names(view) == frozenset()
    plain = V.pe_x64()
    monkeypatch.setattr(type(plain), "store_metadata", lambda self, key, md: 1 / 0)
    _analysis, summary = run(plain, F.msvc_map())
    assert summary.applied and any("could not store the applied names" in t for _l, t, _g in bn.LOG)


def test_tags_are_read_only_for_user_names(monkeypatch):
    view = V.pe_x64()
    base = V.PE_PREFERRED
    V.add_auto(view, bn.SymbolType.FunctionSymbol, base + 0x1170, "sub_1170")
    view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, base + 0x1140, "mine"))
    asked = []
    real = type(view).get_tags_at
    monkeypatch.setattr(type(view), "get_tags_at", lambda self, addr, auto=None: asked.append(addr) or real(self, addr))
    assert adapter.read_existing(view, base + 0x1170).kept_tags == () and asked == []
    adapter.read_existing(view, base + 0x1140)
    assert asked == [base + 0x1140]
    monkeypatch.setattr(type(view), "get_tags_at", lambda self, addr, auto=None: 1 / 0)
    assert adapter.read_existing(view, base + 0x1140).kept_tags == ()
    monkeypatch.setattr(type(view), "get_tags_at", None)
    assert adapter.read_existing(view, base + 0x1140).kept_tags == ()


# --------------------------------------------------------------------------- metadata


def test_stored_state_and_records(monkeypatch):
    view = V.pe_x64()
    assert adapter.stored_state(view) is None
    view.store_metadata(adapter.METADATA_KEY, {"format": "something else"})
    assert adapter.stored_state(view) == {"format": "something else"}
    record = {"file": "a.map", "sha256": "a" * 64}
    assert adapter.store_record(view, record)
    stored = view.query_metadata(adapter.METADATA_KEY)
    assert stored["format"] == METADATA_FORMAT and stored["imports"] == [record]
    assert adapter.store_record(view, dict(record, file="b.map"))
    assert [r["file"] for r in view.query_metadata(adapter.METADATA_KEY)["imports"]] == ["a.map", "b.map"]
    monkeypatch.setattr(type(view), "store_metadata", lambda self, key, md: 1 / 0)
    assert not adapter.store_record(view, record) and any("could not store" in t for _l, t, _g in bn.LOG)
    monkeypatch.setattr(type(view), "query_metadata", None)
    assert adapter.stored_state(view) is None


def test_binding_constants_used():
    assert {GLOBAL, LOCAL, WEAK} == {"global", "local", "weak"}
