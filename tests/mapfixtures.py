"""Deterministic generators of every supported map and list layout from one symbol table.

Nothing here is copied from a real map: each writer lays out the symbols the
way the respective linker or tool documents and prints them (column widths,
wrapped names, headings), so the tests check the readers against known
answers.  Declined formats get short snippets with their marker lines.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Iterable, List, Optional, Sequence, Tuple

from map_import.core.detect import parser_for, title_of
from map_import.core.model import Collector, ParsedMap
from map_import.core.text import Limits, iter_lines


@dataclass(frozen=True)
class Sym:
    name: str
    address: int  # offset from the link base
    kind: str  # "function", "data" or "label"
    size: int
    section: str
    local: bool = False
    thumb: bool = False
    data_type: Optional[str] = None
    module: str = "main.o"


#: The program every writer describes (addresses relative to the link base).
TABLE: Tuple[Sym, ...] = (
    Sym("main", 0x1140, "function", 0x2A, ".text"),
    Sym("compute_something", 0x1170, "function", 0x1F, ".text"),
    Sym("helper_static", 0x11A0, "function", 0x10, ".text", local=True),
    Sym("parse_options_with_a_long_name", 0x11C0, "function", 0x40, ".text", module="opts.o"),
    Sym("table", 0x2000, "data", 0x40, ".rodata"),
    Sym("counter", 0x4010, "data", 4, ".data"),
    Sym("local_flag", 0x4014, "data", 1, ".data", local=True),
    Sym("zeroed", 0x4020, "data", 0x100, ".bss"),
)
CODE_END = 0x1200
SECTIONS = ((".text", 0x1000, 0x1000), (".rodata", 0x2000, 0x1000), (".data", 0x4000, 0x20), (".bss", 0x4020, 0x100))


def by_section(symbols: Sequence[Sym]) -> List[Tuple[str, List[Sym]]]:
    order = [name for name, _start, _size in SECTIONS]
    groups = {name: [] for name in order}
    for sym in sorted(symbols, key=lambda s: s.address):
        groups.setdefault(sym.section, []).append(sym)
    return [(name, groups[name]) for name in order if groups.get(name)] + \
        [(name, items) for name, items in groups.items() if name not in order and items]


def text(lines: Iterable[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode("utf-8")


# --------------------------------------------------------------------------- Microsoft LINK /MAP


def msvc_map(symbols: Sequence[Sym] = TABLE, *, preferred: int = 0x140000000, bits: int = 64, rva: bool = True,
             statics: bool = True, extra_publics: Sequence[str] = ()) -> bytes:
    """A /MAP of a PE linked at ``preferred``: .text in segment 1, .rdata in 2, .data/.bss in 3.

    Segment offsets are ``address - segment start`` with segments at 0x1000
    (.text), 0x2000 (.rdata) and 0x4000 (.data).  ``rva`` False drops the
    ``Rva+Base`` column and the flags (the layout other tools write).
    """
    width = bits // 4
    segments = {".text": (1, 0x1000), ".rodata": (2, 0x2000), ".data": (3, 0x4000), ".bss": (3, 0x4000)}
    lines = [" app", "", " Timestamp is 5f1a2b3c (Thu Jul 23 12:34:56 2020)", "",
             f" Preferred load address is {preferred:0{width}x}", "",
             " Start         Length     Name                   Class",
             " 0001:00000000 00000180H .text$mn                CODE",
             " 0001:00000180 00000080H .text$x                 CODE",
             " 0002:00000000 00000040H .rdata                  DATA",
             " 0002:00000040 00000148H .idata$5                DATA",
             " 0002:00000188 00000010H .00cfg                  DATA",
             " 0003:00000000 00000020H .data                   DATA",
             " 0003:00000020 00000100H .bss                    DATA", "",
             ("  Address         Publics by Value              Rva+Base               Lib:Object" if rva else
              "  Address         Publics by Value"), "",
             " 0000:00000000       __guard_flags              " + "0" * width + "     <absolute>",
             f" 0000:00000000       __ImageBase                {preferred:0{width}x}     <linker-defined>"
             if rva else " 0000:00000000       __ImageBase"]

    def row(sym: Sym) -> str:
        number, start = segments[sym.section]
        offset = sym.address - start
        location = f"{number:04x}:{offset:08x}"
        if not rva:
            return f" {location}       {sym.name}"
        flag = "f" if sym.kind == "function" else " "
        return f" {location}       {sym.name:<26} {preferred + sym.address:0{width}x} {flag}   {sym.module}"

    lines += [row(sym) for sym in sorted(symbols, key=lambda s: s.address) if not sym.local]
    if rva:
        lines.append(f" 0002:00000040       __imp_GetProcAddress       {preferred + 0x2040:0{width}x}     "
                     "kernel32:KERNEL32.dll")
    lines += list(extra_publics)
    lines += ["", " entry point at        0001:00000140", ""]
    if statics:
        lines += [" Static symbols", ""] + [row(sym) for sym in symbols if sym.local] + [""]
    return text(lines)


def symbol_exporter_map(preferred: int = 0x140000000) -> bytes:
    """A map in the layout this suite's Symbol Exporter writes (numbered sections from the binary's own sections;
    a symbol outside every section is listed in segment ``0000`` with its absolute address as the offset)."""
    return text([
        " symbols", "", " Timestamp is 00000000 (Thu Jan  1 00:00:00 1970)", "",
        f" Preferred load address is {preferred:016x}", "",
        " Start         Length     Name                   Class",
        " 0001:00000000 00001000H .text                   CODE",
        " 0002:00000000 00001000H .rdata                  DATA",
        " 0003:00000000 00001000H .data                   DATA", "",
        "  Address         Publics by Value              Rva+Base               Lib:Object", "",
        f" 0000:{preferred:08x}       __dos_header               {preferred:016x}     exported.obj",
        f" 0000:{preferred + 0x3000:08x}       in_gap                     {preferred + 0x3000:016x}     exported.obj",
        f" 0001:00000140       main                       {preferred + 0x1140:016x} f   exported.obj",
        f" 0003:00000010       counter                    {preferred + 0x4010:016x}     exported.obj", "",
        " entry point at        0001:00000140", "",
        " Static symbols", "",
        f" 0001:000001a0       helper_static              {preferred + 0x11a0:016x} f   exported.obj", ""])


# --------------------------------------------------------------------------- GNU ld -Map


def gnu_ld_map(symbols: Sequence[Sym] = TABLE, *, width: int = 16, base: int = 0,
               function_sections: bool = True, archive_members: int = 1, discarded: int = 1) -> bytes:
    """A GNU ld map; static symbols are not listed (GNU ld lists global symbols only).

    ``archive_members`` and ``discarded`` lengthen the lists that precede the memory map (real maps of large
    programs list thousands of entries there).
    """
    def h(value: int) -> str:
        return f"0x{value:0{width}x}"

    lines = ["Archive member included to satisfy reference by file (symbol)", "",
             "/usr/lib/libc.a(printf.o)     main.o (printf)"]
    for index in range(1, archive_members):
        lines += [f"/usr/lib/libc.a(member{index}.o)", f"                              main.o (function_{index})"]
    lines += ["", "Allocating common symbols", "Common symbol       size              file", "",
              "common_buf          0x100             main.o", "",
              "Discarded input sections", "",
              f" .text          {h(0)}        0x0 crt1.o"]
    for index in range(1, discarded):
        lines.append(f" .text.unused_{index:<5} {h(0)}       0x10 lib.o")
    lines += [" .note.GNU-stack",
              f"                {h(0)}        0x0 main.o",
              f"                {h(0x40)}                discarded_symbol", ""]
    lines += ["Memory Configuration", "",
              "Name             Origin             Length             Attributes",
              f"*default*        {h(0)} {h(2 ** (4 * width) - 1)}", "",
              "Linker script and memory map", "",
              "LOAD /usr/lib/crt1.o", "LOAD main.o", "START GROUP", "LOAD /usr/lib/libc.a", "END GROUP",
              '                [!provide]                        PROVIDE (__executable_start = SEGMENT_START '
              '("text-segment", 0x0))',
              f'                {h(base)}                . = SEGMENT_START ("text-segment", 0x0)',
              f"                {h(base + 0x318)}                . = (. + SIZEOF_HEADERS)", ""]
    for name, items in by_section(symbols):
        start = base + min(s.address for s in items)
        end = base + max(s.address + s.size for s in items)
        if name == ".text":
            start = base + 0x1000
        if len(name) >= 15:
            lines += [name, f"                {h(start)} {end - start:#10x}"]
        else:
            lines.append(f"{name:<15} {h(start)} {end - start:#10x}")
        lines.append(f" *({name} {name}.*)")
        if name == ".text":
            lines += [f" .text          {h(base + 0x1000)}       0x40 /usr/lib/crt1.o",
                      f"                {h(base + 0x1000)}                _start",
                      f"                {h(base + 0x1030)}                _dl_relocate_static_pie",
                      f" *fill*         {h(base + 0x1040)}      0x100 "]
        for sym in items:
            section = f"{name}.{sym.name}" if function_sections else name
            if len(section) >= 15:
                lines += [f" {section}", f"                {h(base + sym.address)} {sym.size:#10x} {sym.module}"]
            else:
                lines.append(f" {section:<14} {h(base + sym.address)} {sym.size:#10x} {sym.module}")
            if not sym.local:
                lines.append(f"                {h(base + sym.address)}                {sym.name}")
        if name == ".text":
            lines += [f"                {h(end)}                PROVIDE (__etext = .)",
                      "                [!provide]                        PROVIDE (etext = .)",
                      f"                {h(end)}        0x4 LONG 0x0"]
        if name == ".data":
            lines += [f"                {h(end)}                _edata = .",
                      f"                {h(end)}                . = ALIGN (0x8)"]
        if name == ".bss":
            lines += [f" COMMON         {h(end)}      0x100 main.o",
                      f"                {h(end)}                common_buf",
                      f"                {h(end + 0x100)}                _end = ."]
        lines.append("")
    lines += [f".eh_frame       {h(base + 0x3000)}       0x30", " *(.eh_frame)",
              f" .eh_frame      {h(base + 0x3000)}       0x30 main.o",
              "                                         0x2c (size before relaxing)", "",
              "OUTPUT(a.out elf64-x86-64)", "",
              f".comment        {h(0)}       0x2b", f" .comment       {h(0)}       0x2b main.o",
              f"                {h(0)}                not_a_symbol", "",
              f".debug_info     {h(0)}      0x123", f" .debug_info    {h(0)}      0x123 main.o", "",
              "Cross Reference Table", "", "Symbol                                            File",
              "printf                                            /usr/lib/libc.a(printf.o)",
              f"                {h(0x99)}                after_the_end"]
    return text(lines)


def gnu_expected(symbols: Sequence[Sym] = TABLE, base: int = 0) -> List[Tuple[str, int, str, Optional[int]]]:
    """``(name, address, kind, size)`` a GNU ld map of ``symbols`` lists (labels included)."""
    found = [("_start", base + 0x1000, "function", None), ("_dl_relocate_static_pie", base + 0x1030, "function", None)]
    found += [(s.name, base + s.address, s.kind, s.size) for s in sorted(symbols, key=lambda s: s.address)
              if not s.local]
    return found


# --------------------------------------------------------------------------- LLVM lld -Map


def lld_map(symbols: Sequence[Sym] = TABLE, *, width: int = 16, lma: bool = True, base: int = 0) -> bytes:
    """An lld map: LLVM 7 and later (``lma``: right-justified VMA/LMA heading, space-padded columns) or the older
    layout (left-justified ``Address Size`` heading over zero-padded address and size columns)."""
    def row(address: int, size: int, align: int, indent: int, body: str) -> str:
        if not lma:
            return f"{address:0{width}x} {size:0{width}x} {align:5d} " + " " * indent + body
        return f"{address:{width}x} {address:{width}x} {size:8x} {align:5d} " + " " * indent + body

    if lma:
        header = f"{'VMA':>{width}} {'LMA':>{width}}     Size Align Out     In      Symbol"
    else:
        header = f"{'Address':<{width}} {'Size':<{width}} Align Out     In      Symbol"
    lines = ["", header, row(base + 0x2A8, 0x1C, 1, 0, ".interp"),
             row(base + 0x2A8, 0x1C, 1, 8, "<internal>:(.interp)")]
    for name, items in by_section(symbols):
        start = base + min(s.address for s in items)
        end = base + max(s.address + s.size for s in items)
        lines.append(row(start, end - start, 16, 0, name))
        for sym in items:
            lines.append(row(base + sym.address, sym.size, 16, 8, f"{sym.module}:({name}.{sym.name})"))
            lines.append(row(base + sym.address, sym.size, 1, 16, sym.name))
        if name == ".text":
            lines.append(row(end, 0, 1, 8, "BYTE ( 0x1 )"))
            lines.append(row(end, 0, 1, 8, "PROVIDE_HIDDEN ( __etext = . )"))
        if name == ".data":
            lines.append(row(end, 0, 1, 8, ". = ALIGN ( 8 )"))
    lines += [row(base + 0x3000, 0x40, 8, 0, ".eh_frame"),
              row(base + 0x3000, 0x14, 1, 8, "main.o:(.eh_frame+0x0)"),
              row(base + 0x5000, 0, 1, 0, "_end = ."),
              row(base + 0x5000, 0, 1, 0, ". = ALIGN ( 0x1000 )"),
              row(0, 0x13, 1, 0, ".comment"), row(0, 0x13, 1, 8, "<internal>:(.comment)"),
              row(0, 0, 1, 16, "comment_marker")]
    return text(lines)


#: A small Windows program (offsets from the image base) in the sections of ``layouts.pe``.
PE_TABLE: Tuple[Sym, ...] = (
    Sym("main", 0x1010, "function", 0x20, ".text$mn", module="main.obj"),
    Sym("compute_something", 0x1030, "function", 0x18, ".text$mn", module="main.obj"),
    Sym("helper_function", 0x1050, "function", 0x10, ".text$mn", module="util.obj"),
    Sym("banner", 0x2000, "data", 0x20, ".rdata", module="main.obj"),
    Sym("counter", 0x4000, "data", 4, ".data", module="main.obj"),
    Sym("zeroed", 0x4010, "data", 0x100, ".bss", module="main.obj"),
)


def lld_link_map(symbols: Sequence[Sym] = PE_TABLE) -> bytes:
    """An lld-link ``/lldmap`` file: the old lld layout (``Address Size Align Out In Symbol``), every row as
    ``%08x %08x %5d`` of the relative virtual address, the size and the alignment, then the output section, the
    ``object:(section)`` input chunk indented by 8 or the symbol indented by 16 (sizes of symbols are 0)."""
    def row(address: int, size: int, align: int, indent: int, body: str) -> str:
        return f"{address:08x} {size:08x} {align:5d} " + " " * indent + body

    outputs = ((".text", 0x1000, 0x80), (".rdata", 0x2000, 0x40), (".data", 0x4000, 0x110))
    lines = [" Address  Size     Align Out     In      Symbol"]
    for out, start, size in outputs:
        lines.append(row(start, size, 4096, 0, out))
        members = [sym for sym in symbols if (sym.section.split("$")[0] if sym.section != ".bss" else ".data") == out]
        for sym in sorted(members, key=lambda item: item.address):
            lines.append(row(sym.address, sym.size, 16, 8, f"{sym.module}:({sym.section})"))
            lines.append(row(sym.address, 0, 0, 16, sym.name))
    lines += [row(0x5000, 0x10, 4096, 0, ".reloc"), row(0x5000, 0x10, 4, 8, "<internal>:(.reloc)")]
    return text(lines)


def mingw_pe_map(symbols: Sequence[Sym] = PE_TABLE, base: int = 0x140000000) -> bytes:
    """A GNU ld map of a mingw-w64 PE image: ``__image_base__``, input sections such as ``.text$mn`` under
    ``*(.text$*)``, and import address table entries (``.idata$5`` with ``__imp_`` symbols)."""
    def h(value: int) -> str:
        return f"0x{value:016x}"

    lines = ["Archive member included to satisfy reference by file (symbol)", "",
             "libkernel32.a(dkhxs00012.o)   main.o (ExitProcess)", "",
             "Memory Configuration", "",
             "Name             Origin             Length             Attributes",
             f"*default*        {h(0)} {h((1 << 64) - 1)}", "",
             "Linker script and memory map", "",
             "LOAD crt2.o", "LOAD main.o",
             f"                {h(base)}                __image_base__ = 0x{base:x}", ""]
    groups = ((".text", 0x1000, 0x80, " *(.text$*)"), (".rdata", 0x2000, 0x40, " *(.rdata)"),
              (".data", 0x4000, 0x10, " *(.data)"), (".bss", 0x4010, 0x100, " *(.bss)"))
    for out, start, size, rule in groups:
        lines += [f"{out:<15} {h(base + start)} {size:#10x}", rule]
        for sym in sorted((sym for sym in symbols if sym.section.split("$")[0] == out), key=lambda item: item.address):
            lines.append(f" {sym.section:<14} {h(base + sym.address)} {sym.size:#10x} {sym.module}")
            lines.append(f"                {h(base + sym.address)}                {sym.name}")
        lines.append("")
    lines += [f".idata          {h(base + 0x3000)}       0x60", " SORT_BY_NAME(*)(.idata$2)",
              f" .idata$2       {h(base + 0x3000)}       0x14 libkernel32.a(dkhxs00000.o)",
              f"                {h(base + 0x3000)}                _head_libkernel32_a",
              " SORT_BY_NAME(*)(.idata$5)",
              f" .idata$5       {h(base + 0x3040)}        0x8 libkernel32.a(dkhxs00012.o)",
              f"                {h(base + 0x3040)}                __imp_ExitProcess", "",
              "OUTPUT(a.exe pei-x86-64)"]
    return text(lines)


# --------------------------------------------------------------------------- Arm armlink


ARM_TABLE: Tuple[Sym, ...] = (
    Sym("__Vectors", 0x08000000, "data", 4, "RESET", module="startup.o"),
    Sym("Reset_Handler", 0x08000130, "function", 8, ".text", thumb=True, module="startup.o"),
    Sym("main", 0x08000210, "function", 48, ".text.main", thumb=True),
    Sym("static_helper", 0x08000200, "function", 20, ".text.static_helper", local=True, thumb=True),
    Sym("arm_isr", 0x08000300, "function", 16, ".text", module="isr.o"),
    Sym("a_symbol_name_well_beyond_the_forty_character_name_column", 0x08000400, "function", 8, ".text",
        thumb=True, module="x.o"),
    Sym("SystemCoreClock", 0x20000000, "data", 4, ".data.SystemCoreClock", module="system.o"),
    Sym("local_buf", 0x20000010, "data", 32, ".bss.local_buf", local=True),
    Sym("empty_data", 0x20000040, "data", 0, ".bss", module="x.o"),
)


def armlink_map(symbols: Sequence[Sym] = ARM_TABLE, *, overlay: bool = False, cross_references: int = 1,
                component: bool = True) -> bytes:
    """An armlink map; ``cross_references`` lines precede the symbol table (real maps list thousands)."""
    def row(sym: Sym) -> str:
        value = sym.address | (1 if sym.thumb else 0)
        kind = ("Thumb Code" if sym.thumb else "ARM Code") if sym.kind == "function" else "Data"
        ov = "  1  " if overlay else "   "
        return f"    {sym.name:<40} 0x{value:08x}{ov}{kind:<11} {sym.size:5d}  {sym.module}({sym.section})"

    header = "    Symbol Name                              Value     Ov Type        Size  Object(Section)"
    lines = (["Component: ARM Compiler 6.16 Tool: armlink [5dfeb700]", ""] if component else []) + \
        ["=" * 78, "", "Section Cross References", ""]
    lines += [f"    main.o(.text.main) refers to util.o(.text.helper{index}) for helper{index}"
              if index else "    main.o(.text.main) refers to util.o(.text.helper) for helper"
              for index in range(cross_references)]
    lines += ["", "Removing Unused input sections from the image.", "",
              "=" * 78, "", "Image Symbol Table", "", "    Local Symbols", "", header, "",
              "    ../main.c                                0x00000000   Number         0  main.o ABSOLUTE",
              "    .text                                    0x0800019c   Section        0  startup.o(.text)"]
    lines += [row(s) for s in symbols if s.local]
    lines += ["", "    Global Symbols", "", header, "",
              "    __Vectors_Size                           0x0000010c   Number         0  startup.o ABSOLUTE",
              "    BuildAttributes$$THM_ISAv4$E$P$D$K$B$S$PE$A:L22UL41UL21$X:L11$S22US41US21$IEEE1 "
              "0x00000000   Number         0  anon$$obj.o ABSOLUTE"]
    lines += [row(s) for s in symbols if not s.local]
    lines += ["    this line does not belong to the table", "",
              "=" * 78, "", "Memory Map of the image", "", "  Image Entry point : 0x08000131", "",
              "  Load Region LR_IROM1 (Base: 0x08000000, Size: 0x00000478, Max: 0x00010000, ABSOLUTE)", "",
              "    Execution Region ER_IROM1 (Exec base: 0x08000000, Load base: 0x08000000, Size: 0x00000450, "
              "Max: 0x00010000, ABSOLUTE)", "",
              "    Exec Addr    Load Addr    Size         Type   Attr      Idx    E Section Name        Object", "",
              "    0x08000000   0x08000000   0x0000010c   Data   RO            3    RESET               startup.o", "",
              "    Execution Region RW_IRAM1 (Base: 0x20000000, Size: 0x00000060, Max: 0x00005000, ABSOLUTE)", "",
              "    Execution Region BROKEN (Size: 0x10)", "",
              "=" * 78, "", "Image component sizes", "",
              "    Global Symbols that look like rows here are ignored", ""]
    return text(lines)


# --------------------------------------------------------------------------- IAR ILINK


def _iar_hex(value: int, separators: bool) -> str:
    digits = f"{value:x}"
    if not separators or len(digits) <= 4:
        return "0x" + digits
    return "0x" + digits[:-4] + "'" + digits[-4:]


#: Weak default handlers as a startup file's PUBWEAK entries appear in the entry list (``Wk`` scope).
IAR_WEAK = (("HardFault_Handler", 0x080001F2), ("SysTick_Handler", 0x080001F4))


def iar_map(symbols: Sequence[Sym] = ARM_TABLE, *, arm: bool = True, separators: bool = True,
            weak_handlers: bool = False) -> bytes:
    """An IAR ILINK map; ``weak_handlers`` adds the :data:`IAR_WEAK` entries (Thumb code, ``Wk`` scope)."""
    target = "ARM" if arm else "STM8"
    lines = ["###############################################################################", "#",
             f"# IAR ELF Linker V8.50.4.261/W32 for {target}                  20/Feb/2021  12:00:00",
             "# Copyright 2007-2020 IAR Systems AB.", "#", "#    Output file  =  out.out", "#",
             "###############################################################################", "",
             "*" * 79, "*** PLACEMENT SUMMARY", "***", "",
             "\"A0\":  place at address 0x800'0000 { ro section .intvec };", "",
             "*" * 79, "*** ENTRY LIST", "***", "",
             "Entry                       Address   Size  Type      Object",
             "-----                       -------   ----  ----      ------",
             ".iar.init_table$$Base       0x800'0174          --   Gb  - Linker created -"]
    for sym in symbols:
        value = sym.address | (1 if sym.thumb and arm else 0)
        kind = "Code" if sym.kind == "function" else "Data"
        scope = "Lc" if sym.local else "Gb"
        size = f"{sym.size:#x}" if sym.size else ""
        address = _iar_hex(value, separators)
        if len(sym.name) > 26:
            lines += [sym.name, f"{'':28}{address:>11} {size:>6}  {kind}  {scope}  {sym.module} [1]"]
        else:
            lines.append(f"{sym.name:<28}{address:>11} {size:>6}  {kind}  {scope}  {sym.module} [1]")
    if weak_handlers:
        lines += [f"{name:<28}{_iar_hex(address | (1 if arm else 0), separators):>11}    0x2  Code  Wk  startup.o [1]"
                  for name, address in IAR_WEAK]
    lines += ["odd_data_byte               0x2000'0051    0x1  Data  Gb  x.o [1]",
              "a_lone_wrapped_name_followed_by_nothing_useful", "not a row either", "",
              "[1] = Debug/Obj", "[2] = dl7M_tln.a", "",
              "  8 156 bytes of readonly  code memory", "", "Errors: none", "Warnings: none", "",
              "*" * 79, "*** CALL GRAPH", "***", "", "after_table                 0x800'0500   0x10  Code  Gb  x.o [1]"]
    return text(lines)


# --------------------------------------------------------------------------- TI linker


TI_TABLE: Tuple[Sym, ...] = (
    Sym("ResetISR", 0x0000026C, "function", 0, ".text", thumb=True),
    Sym("main", 0x000005E8, "function", 0, ".text", thumb=True),
    Sym("C$$EXIT", 0x00000A70, "function", 0, ".text"),
    Sym("g_ui32Counter", 0x20000200, "data", 0, ".bss"),
    Sym("g_table", 0x00000C00, "data", 0, ".const"),
    Sym("vectors", 0x00000000, "data", 0, ".intvecs"),
)


def ti_map(symbols: Sequence[Sym] = TI_TABLE, *, c2000: bool = False) -> bytes:
    banner = "TMS320C2000 Linker PC v22.6.0" if c2000 else "TI ARM Linker PC v20.2.5"

    def addr(sym: Sym) -> int:
        return sym.address | (1 if sym.thumb and not c2000 else 0)

    page = "0     " if c2000 else ""
    lines = ["*" * 78, f"                  {banner}                     ", "*" * 78,
             ">> Linked Fri Mar 19 10:00:00 2021", "", "OUTPUT FILE NAME:   <blinky.out>",
             'ENTRY POINT SYMBOL: "_c_int00_noargs"  address: 00000a71', "", "",
             "MEMORY CONFIGURATION", "",
             "         name            origin    length      used     unused   attr    fill",
             "----------------------  --------  ---------  --------  --------  ----  --------",
             "  FLASH                 00000000   00040000  00000c4a  0003f3b6  R  X", "", "",
             "SECTION ALLOCATION MAP", "",
             " output                                  attributes/",
             "section   page    origin      length       input sections",
             "--------  ----  ----------  ----------   ----------------",
             ".intvecs   0    00000000    0000026c     ",
             "                  00000000    0000026c     startup.obj (.intvecs)", "",
             ".text      0    0000026c    000009c0     ",
             "                  0000026c    0000037c     driverlib.lib : sysctl.obj (.text:SysCtlClockGet)",
             "                  000005e8    000000a0     main.obj (.text:main)", "",
             ".TI.ramfunc.with_a_long_name",
             "*          0    00000c40    00000010     RUN ADDR = 20000400", "",
             ".const     0    00000c00    00000040     ",
             ".bss       0    20000200    00000004     UNINITIALIZED",
             "                  20000200    00000004     (.common:g_ui32Counter)", "",
             "MODULE SUMMARY", "", "       Module          code   ro data   rw data",
             "       main.obj        160    0         4", "", "",
             "GLOBAL SYMBOLS: SORTED ALPHABETICALLY BY Name ", "",
             f"{'page  ' if c2000 else ''}address   name                          ",
             f"{'----  ' if c2000 else ''}-------   ----                          "]
    lines += [f"{page}{addr(s):08x}  {s.name}" for s in sorted(symbols, key=lambda s: s.name)]
    lines += ["", "GLOBAL SYMBOLS: SORTED BY Symbol Address ", "",
              f"{'page  ' if c2000 else ''}address   name                          ",
              f"{'----  ' if c2000 else ''}-------   ----                          ",
              f"{page}00000000  __TI_static_base__            ",
              f"{page}00000200  __STACK_SIZE                  ",
              f"{page}00000c41  .TI.ramfunc_bound             ",
              f"{page}00000c50  ___text__                     "]
    lines += [f"{page}{addr(s):08x}  {s.name}" for s in sorted(symbols, key=lambda s: s.address)]
    lines += [f"{page}20000300  outside_any_section", f"{page}UNDEFED   __TI_CINIT_Base",
              "this is not a symbol row", "", "[12 symbols]", f"{page}00000999  after_the_count"]
    return text(lines)


# --------------------------------------------------------------------------- splat / decomp-toolkit


def splat_symbols() -> bytes:
    return text([
        "// symbol_addrs.txt for the test program",
        "osSendMesg = 0x80001234; // type:func",
        "gCounter = 0x80012340; // type:s32 size:0x4",
        "gTable = 0x80012400; // type:u16 size:0x40",
        "jtbl_80045678 = 0x80045678; // type:jtbl rom:0x45678",
        "func_ovl_a = 0x80400000; // type:func segment:ovl_a",
        "func_ovl_b = 0x80400000; // type:func segment:ovl_b",
        "dead = 0x80002000; // ignore:true",
        "gVec = 0x80012500; // type:Vec3f size:0xC",
        "D_80012600 = 0x80012600; // type:asciz size:0x10",
        "plain_sym = 0x80001300;",
        "abs_sym = 0x00000010; // absolute:true",
        "gPtr = 0x80012700; // type:char*",
        "gOther = 0x80012710; // type:weird",
        "# a hash comment",
        "",
        "this line is not a symbol",
    ])


def dtk_symbols() -> bytes:
    return text([
        "__start = .init:0x80003100; // type:function size:0x14C scope:global",
        "__init_hardware = .init:0x80003400; // type:function size:0x20 scope:local",
        "lbl_80005920 = .data:0x80005920; // type:object size:0x10 data:4byte",
        "@1234 = .rodata:0x80005678; // type:object size:0x8 scope:local data:double",
        "_SDA_BASE_ = .sdata:0x80006000; // type:label scope:global",
        "_f_init = ABS:0x80003100; // type:label",
        ".text = .text:0x80003500; // type:section",
        "str_hello = .data:0x80005940; // type:object size:0xC data:string",
        "weak_thing = .text:0x80003600; // type:function size:0x8 scope:weak",
        "untyped = .text:0x80003700;",
        "garbage line",
    ])


# --------------------------------------------------------------------------- plain lists


def list_address_name(prefix: str = "") -> bytes:
    return text(["# n64sym output", f"{prefix}80001000 osInitialize", f"{prefix}80001234 osSendMesg",
                 f"{prefix}80012340 gCounter", "not an entry line at all"])


def list_nm(*, sizes: bool = False, kallsyms: bool = False) -> bytes:
    rows = [("0000000000001140", "000000000000002a", "T", "main"),
            ("00000000000011a0", "0000000000000010", "t", "helper_static"),
            ("0000000000004010", "0000000000000004", "D", "counter"),
            ("0000000000004020", "0000000000000100", "B", "zeroed"),
            ("0000000000002000", "0000000000000040", "R", "table"),
            ("0000000000004030", "0000000000000008", "V", "weak_object"),
            ("0000000000001300", "0000000000000010", "W", "weak_function"),
            ("0000000000000000", "0000000000000000", "A", "abs_value"),
            ("0000000000001400", "0000000000000000", "N", "debug_thing")]
    lines = ["main.o:"]
    for address, size, letter, name in rows:
        suffix = "\t[ext4]" if kallsyms and name == "helper_static" else ""
        lines.append(f"{address} {size} {letter} {name}{suffix}" if sizes else f"{address} {letter} {name}{suffix}")
    lines.append("                 U printf")
    return text(lines)


#: ``(address, size or None, letter, name)`` of :func:`list_nm_mixed`, in the order ``nm`` prints them.
NM_MIXED = (
    (0x4010, None, "B", "__bss_start"), (0x4010, 0x1, "b", "completed.0"), (0x4000, 0x4, "D", "counter"),
    (0x4010, None, "D", "_edata"), (0x4018, None, "B", "_end"), (0x1168, None, "T", "_fini"),
    (0x1000, None, "T", "_init"), (0x2000, 0x4, "R", "_IO_stdin_used"), (0x1139, 0xB, "T", "main"),
    (0x1150, 0x16, "t", "hidden"), (0x1040, 0x26, "T", "_start"), (0x3D00, 0x18, "V", "vtable for K"),
    (0x3D20, None, "V", "typeinfo name for K"), (0x11A0, 0x20, "t", "sq(int, int) [clone .constprop.0]"),
)


def list_nm_mixed(rows=NM_MIXED) -> bytes:
    """``nm -S -C --defined-only`` output as GNU binutils prints it: the size column only for symbols whose size
    is not zero, so lines with and without it mix in one list."""
    return text([f"{address:016x} {size:016x} {letter} {name}" if size else f"{address:016x} {letter} {name}"
                 for address, size, letter, name in rows])


def list_ghidra() -> bytes:
    return text(["main 00401000 f", "counter ram:0x00404010 l", "label_only 0x00401200", "data_thing 00404020 l"])


def list_project64() -> bytes:
    return text(["80001000,code,osInitialize", "80012340,u32,gCounter,the frame counter", "80012400,v3,gPosition",
                 "80012500,data,gBlob", "80012600,double,gTime", "80012700,bogus,skipped"])


# --------------------------------------------------------------------------- declined formats

DELPHI = text([" Start         Length     Name                   Class", " 0001:00401000 0000F1234H .text  CODE", "",
               "Detailed map of segments", "",
               " 0001:00000000 0000A0D4 C=CODE     S=.text    G=(none)   M=System   ACBP=A9", "",
               "  Address         Publics by Name", ""])
BORLAND = text([" Start         Length     Name                   Class", " 0001:00000000 00001234H _TEXT  CODE", "",
                "  Address         Publics by Name", "", " 0001:00000000       _main", "",
                "  Address         Publics by Value", "", " 0001:00000000       _main"])
CODEWARRIOR = text([".init section layout", "  Starting        Virtual", "  address  Size   address",
                    "  -----------------------", "  00000000 000144 80003100  1 .init \tos.a os.c"])
CODEWARRIOR_LINKER = text(["Link map of __start", "Linker generated symbols:", "  _stack_addr 80400000"])
X64DBG = text(["{", '  "labels": [', "    {", '      "module": "app.exe",', '      "address": "0x1000",',
               '      "manual": true,', '      "text": "main"', "    }", "  ]", "}"])
WATCOM = text(["Open Watcom Linker Version 2.0 beta Oct 15 2023 01:52:14 (64-bit)",
               "Copyright (c) 2002-2023 The Open Watcom Contributors. All Rights Reserved.",
               "Created on:       23/10/15 12:00:00", "Executable Image: app.exe"])


def with_names(symbols: Sequence[Sym], **changes) -> Tuple[Sym, ...]:
    return tuple(replace(sym, **changes) for sym in symbols)


def parse(data: bytes, dialect: str, limits: Limits = Limits(), encoding: str = "utf-8") -> ParsedMap:
    """``data`` read by the ``dialect`` reader (no detection)."""
    collector = Collector(dialect, title_of(dialect), limits)
    parser_for(dialect)(iter_lines(data, encoding, limits), collector)
    return collector.finish()


def rows(parsed: ParsedMap) -> List[tuple]:
    """``(name, address, kind, size, thumb, binding)`` of every parsed symbol."""
    return [(s.name, s.address, s.kind, s.size, s.thumb, s.binding) for s in parsed.symbols]
