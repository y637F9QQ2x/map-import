"""Fake Binary Ninja views shaped like the binaries the generated maps describe."""

from __future__ import annotations

from typing import Optional

import binaryninja as bn

R = bn.SegmentFlag.SegmentReadable
W = bn.SegmentFlag.SegmentWritable
X = bn.SegmentFlag.SegmentExecutable
CODE = bn.SectionSemantics.ReadOnlyCodeSectionSemantics
RODATA = bn.SectionSemantics.ReadOnlyDataSectionSemantics
RWDATA = bn.SectionSemantics.ReadWriteDataSectionSemantics
EXTERNAL = bn.SectionSemantics.ExternalSectionSemantics

PE_PREFERRED = 0x140000000
PE_REBASED = 0x7FF612340000
PIE_BASE = 0x555555554000


def pe_x64(image_base: int = PE_PREFERRED, *, platform: bool = True) -> bn.BinaryView:
    """A PE image (header, .text, .rdata, .data) at ``image_base``, like the map of ``msvc_map``."""
    arch = bn.Architecture("x86_64", 8)
    return bn.BinaryView(
        start=image_base, length=0x5000, arch=arch, image_base=image_base,
        platform=bn.Platform("windows-x86_64", arch) if platform else None,
        segments=[bn.Segment(image_base, 0x1000, R), bn.Segment(image_base + 0x1000, 0x1000, R | X),
                  bn.Segment(image_base + 0x2000, 0x1000, R), bn.Segment(image_base + 0x4000, 0x1000, R | W)],
        sections=[bn.Section(".text", image_base + 0x1000, 0x1000, CODE),
                  bn.Section(".rdata", image_base + 0x2000, 0x1000, RODATA),
                  bn.Section(".data", image_base + 0x4000, 0x1000, RWDATA)],
        filename="/samples/app.exe")


def pie_elf(base: int = PIE_BASE, *, platform: bool = True, sections: bool = True) -> bn.BinaryView:
    """A position-independent ELF loaded at ``base``, like the maps of ``gnu_ld_map``/``lld_map`` at link base 0."""
    arch = bn.Architecture("x86_64", 8)
    return bn.BinaryView(
        start=base, length=0x5000, arch=arch, image_base=base,
        platform=bn.Platform("linux-x86_64", arch) if platform else None,
        segments=[bn.Segment(base, 0x1000, R), bn.Segment(base + 0x1000, 0x1000, R | X),
                  bn.Segment(base + 0x2000, 0x1000, R), bn.Segment(base + 0x4000, 0x1000, R | W)],
        sections=[bn.Section(".text", base + 0x1000, 0x1000, CODE), bn.Section(".rodata", base + 0x2000, 0x1000, RODATA),
                  bn.Section(".data", base + 0x4000, 0x20, RWDATA), bn.Section(".bss", base + 0x4020, 0x200, RWDATA),
                  bn.Section(".extern", base + 0x4800, 0x100, EXTERNAL)] if sections else [],
        filename="/samples/app")


def cortex_m(*, ram: bool = True, platform: str = "thumb2") -> bn.BinaryView:
    """A Cortex-M image: flash at 0x08000000 (and RAM at 0x20000000 unless ``ram`` is off)."""
    arch = bn.Architecture(platform, 4)
    thumb = bn.Platform("thumb2", bn.Architecture("thumb2", 4))
    plat = thumb if platform == "thumb2" else bn.Platform(platform, arch, thumb=thumb)
    segments = [bn.Segment(0x08000000, 0x10000, R | X)]
    if ram:
        segments.append(bn.Segment(0x20000000, 0x5000, R | W))
    return bn.BinaryView(start=0x08000000, length=0x10000 if not ram else 0x18005000, arch=arch, platform=plat,
                         segments=segments, image_base=0x08000000, filename="/samples/firmware.bin")


def ti_view() -> bn.BinaryView:
    arch = bn.Architecture("armv7", 4)
    thumb = bn.Platform("thumb2", bn.Architecture("thumb2", 4))
    return bn.BinaryView(start=0, length=0x20001000, arch=arch, platform=bn.Platform("armv7", arch, thumb=thumb),
                         segments=[bn.Segment(0, 0x40000, R | X), bn.Segment(0x20000000, 0x1000, R | W)],
                         filename="/samples/blinky.out")


def raw_blob(start: int = 0x80000000, length: int = 0x800000, *, arch: str = "mips32",
             platform: bool = True, segments: bool = True) -> bn.BinaryView:
    """A raw image mapped read/write/execute (an N64 or GameCube RAM dump, a loaded blob)."""
    architecture = bn.Architecture(arch, 4, bn.Endianness.BigEndian)
    return bn.BinaryView(start=start, length=length, arch=architecture,
                         platform=bn.Platform(arch, architecture) if platform else None,
                         segments=[bn.Segment(start, length, R | W | X)] if segments else [],
                         filename="/samples/rom.z64")


def gamecube(sections: bool = True) -> bn.BinaryView:
    arch = bn.Architecture("ppc", 4, bn.Endianness.BigEndian)
    base = 0x80003100
    return bn.BinaryView(
        start=base, length=0x10000, arch=arch, platform=bn.Platform("ppc", arch),
        segments=[bn.Segment(base, 0x2000, R | X), bn.Segment(base + 0x2000, 0xE000, R | W)],
        sections=[bn.Section(".init", base, 0x400, CODE), bn.Section(".text", base + 0x400, 0x1C00, CODE),
                  bn.Section(".rodata", 0x80005600, 0x100, RODATA), bn.Section(".data", 0x80005900, 0x700, RWDATA)]
        if sections else [],
        filename="/samples/main.dol")


def add_auto(view: bn.BinaryView, kind, address: int, name: str, full: Optional[str] = None,
             raw: Optional[str] = None) -> None:
    view.define_auto_symbol(bn.CoreSymbol(kind, address, name, full, raw))
