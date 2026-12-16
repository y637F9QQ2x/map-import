"""Core view layouts that match the fake views in ``bnviews.py`` (for tests that do not need Binary Ninja)."""

from __future__ import annotations

from map_import.core.rebase import Region, ViewLayout, ViewSection


def pe(base: int = 0x140000000) -> ViewLayout:
    return ViewLayout.build(
        base, base + 0x5000, base, 8, False,
        [Region(base, base + 0x1000), Region(base + 0x1000, base + 0x2000, x=True),
         Region(base + 0x2000, base + 0x3000), Region(base + 0x4000, base + 0x5000, w=True)],
        [ViewSection(".text", base + 0x1000, base + 0x2000, "code"),
         ViewSection(".rdata", base + 0x2000, base + 0x3000, "rodata"),
         ViewSection(".data", base + 0x4000, base + 0x5000, "rwdata")])


def pie(base: int = 0x555555554000) -> ViewLayout:
    return ViewLayout.build(
        base, base + 0x5000, base, 8, False,
        [Region(base, base + 0x1000), Region(base + 0x1000, base + 0x2000, x=True),
         Region(base + 0x2000, base + 0x3000), Region(base + 0x4000, base + 0x5000, w=True)],
        [ViewSection(".text", base + 0x1000, base + 0x2000, "code"),
         ViewSection(".rodata", base + 0x2000, base + 0x3000, "rodata"),
         ViewSection(".data", base + 0x4000, base + 0x4020, "rwdata"),
         ViewSection(".bss", base + 0x4020, base + 0x4220, "rwdata")])


def cortex_m(ram: bool = True) -> ViewLayout:
    regions = [Region(0x08000000, 0x08010000, x=True)]
    if ram:
        regions.append(Region(0x20000000, 0x20005000, w=True))
    return ViewLayout.build(0x08000000, 0x20005000 if ram else 0x08010000, 0x08000000, 4, True, regions)


def ti() -> ViewLayout:
    return ViewLayout.build(0, 0x20001000, 0, 4, True,
                            [Region(0, 0x40000, x=True), Region(0x20000000, 0x20001000, w=True)])


def raw(start: int = 0x80000000, length: int = 0x800000) -> ViewLayout:
    return ViewLayout.build(start, start + length, start, 4, False, [Region(start, start + length, w=True, x=True)])


def gamecube() -> ViewLayout:
    base = 0x80003100
    return ViewLayout.build(
        base, base + 0x10000, base, 4, False,
        [Region(base, base + 0x2000, x=True), Region(base + 0x2000, base + 0x10000, w=True)],
        [ViewSection(".init", base, base + 0x400, "code"), ViewSection(".text", base + 0x400, base + 0x2000, "code"),
         ViewSection(".rodata", 0x80005600, 0x80005700, "rodata"),
         ViewSection(".data", 0x80005900, 0x80006000, "rwdata")])
