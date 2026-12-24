# Symbol Map Import

Symbol Map Import applies a linker map or a text symbol list to the open
view in Binary Ninja. It reads the file, works out where its addresses sit in
the view, names the symbols that land in the view, creates functions for code
symbols and data variables for data symbols whose size or type the file
states, and applies all of it as one undo step with a Markdown report. Names
you gave and imports are kept; a newer map updates the names an earlier
import applied.

It reads Microsoft LINK `/MAP` files, GNU ld and LLVM lld `-Map` files, Arm
armlink (Keil) symbol tables, IAR ILINK and TI linker maps, splat
`symbol_addrs.txt`, decomp-toolkit `symbols.txt`, and plain lists (`nm`,
`System.map`, n64sym, Project64 `.sym` and Ghidra ImportSymbolsScript
layouts).

Both commands are in the `Plugins > Symbol Map Import` menu; the settings are
under `Settings > Symbol Map Import` (keys `map_import.*`); log messages come
from the `Symbol Map Import` logger.

## Features

### Format detection

The opening lines of the file decide its format. Linker maps are recognized
by marker lines: `Publics by Value`, `Linker script and memory map`, the lld
column header, `Image Symbol Table`, `*** ENTRY LIST`, the TI global symbol
table, and the headings that open GNU ld and armlink maps. Because those
headings count as markers, long archive, discarded-section or cross-reference
lists before the symbols do not matter. Symbol files and lists are recognized
by their line grammar. The `map_import.format` setting picks a reader by hand
when needed.

### Linker maps

- Microsoft LINK `/MAP`: publics and static symbols, the `f` flag for
  functions, the contribution table for sections and classes, `<absolute>`
  constants skipped, `<linker-defined>` symbols as labels, symbols outside
  every section (segment `0000` with an `Rva+Base` address, as Symbol
  Exporter writes them) at their address. Maps in the same layout without
  the `Rva+Base` column (as other tools write them) are resolved by
  `segment:offset` through the view's section names, or by section order
  when the counts agree.
- GNU ld `-Map`: output and input sections (also wrapped onto the next
  line), symbols with their kind from the input section, exact sizes for
  symbols in an input section named after them (`-ffunction-sections`,
  `-fdata-sections`) and for `COMMON` blocks, assignments and `PROVIDE` as
  labels; discarded and debug sections are skipped. This includes mingw-w64
  maps of PE images (`.text$mn`, `.idata$5` and `__imp_` entries).
- LLVM lld `-Map` (ELF): 32- and 64-bit column layouts with or without the
  LMA column (also the older zero-padded layout), symbol sizes from the size
  column, assignments of `.` or of a plain number as labels (lld prints the
  location counter, not the value, so assignments of other expressions are
  counted as link-time constants and skipped), Arm mapping symbols (`$a`,
  `$t`, `$d`, `$x`) skipped. The same reader takes the `/lldmap` file of
  lld-link (relative virtual addresses, placed on a PE view by matching its
  sections).
- Arm armlink (Keil): local and global symbol tables, `Thumb Code` entries as
  Thumb functions at the even address, data sizes, execution regions.
- IAR ILINK: the entry list with long names on their own line, `'` digit
  separators, global, local and weak (`Wk`) entries, Thumb functions on Arm
  targets, linker-created entries as labels.
- TI linkers (Arm, Arm Clang, MSP430, C2000, C6000, ARP32, PRU): the global
  symbols sorted by address, kinds from the section allocation map (on C2000
  from the sections of the symbol's own page), Thumb functions on Arm,
  linker constants such as `__STACK_SIZE` skipped.

### Symbol files and lists

splat `symbol_addrs.txt` files give types, sizes, `rom:`/`segment:` overlays
and `ignore:true`; decomp-toolkit `symbols.txt` files give sections, types,
scopes, sizes and element types. One-symbol-per-line lists come in these
layouts:

- `address name` (n64sym)
- `address [size] letter name` (`nm`, `nm -S` with or without the size column
  on each line, `nm -C` with demangled names such as `ns::K::f(int) const` and
  GCC clones such as `f(int) [clone .cold]`, `System.map`, `/proc/kallsyms`)
- `name address [f|l]` (Ghidra ImportSymbolsScript)
- `address,type,name` (Project64 `.sym`)

### Address mapping

The addresses can be taken as listed, moved from the map's preferred load
address to the view's image base (a rebased PE), moved by the most common
difference between equally named sections (a position-independent ELF loaded
at another base), read as offsets from the image base, or moved by an offset
you type. Each candidate is measured on a sample of up to 20,000 symbols: the
share that lands in the view's segments and the share of functions that land
in executable segments. Automatic mode applies a mapping only when it places
at least half of the sample in the view, or at least 90% of the sampled
functions (8 or more) in executable segments (a firmware image loaded
without the RAM its map lists). Otherwise it applies nothing, and the report
lists what was tried.

### Symbols, functions and data variables

Each address gets one symbol (functions, data and labels; global, weak and
local bindings). A function is created at every code symbol that has none;
Thumb functions go on the Thumb platform (from armlink, IAR and TI type
columns, and from odd function addresses in lld maps and `nm` lists on a view
that can hold Thumb code). A data variable is defined at every data symbol
with a stated size or type where the view has none (an integer, float,
character or string type, or a byte array). Mangled names are demangled with
the demanglers Binary Ninja has, and names that are already demangled
(`ns::K::f(int) const`) get a short name. Several names at one address are
reported as aliases of one primary name.

### Kept and replaced names

Names you gave stay, and their addresses get one `Map Name Kept` tag.
Imports and existing data variables stay as well. Names that analysis or the
loader made are replaced unless `map_import.replaceAutoNames` is off. Names
an earlier import applied, and that nobody changed since, are replaced by the
names of a newer map (the iterative workflow of decompilation projects); a
name you typed over one of them is yours and stays. Importing the same file
again changes nothing.

### Size limits and cancelling

The file is read in 1 MiB windows with progress and Cancel (asked before
every window, also inside very long lines); cancelling while changes are
written undoes all of them. Files over 256 MiB, 16 million lines or 2 million
symbols are refused with a message, lines over 65,536 characters are skipped
and counted, and names are cut at 4096 characters.

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`) once it
is listed there, or copy (or clone) this repository into the Binary Ninja
user plugin directory (`Plugins > Open Plugin Folder...`) and restart Binary
Ninja. It needs Binary Ninja build 10601 or later with Python 3 and no other
packages.

## Usage

| Command | What it does |
|---|---|
| Plugins > Symbol Map Import > Import Map or Symbol File... | Asks for a file and how to place its addresses, then applies it as one undo step and shows the report. |
| Plugins > Symbol Map Import > Preview Map or Symbol File (No Changes)... | Asks the same questions and shows the report of what an import would do, without changing the view. |

The address dialog offers three choices:

| Choice | What it does |
|---|---|
| Automatic (closest fit) | Tries every mapping listed under Address mapping and applies the closest fit, or nothing when none meets the threshold given there. |
| As listed in the file | Takes the addresses as they are; symbols that fall outside the view are counted and listed. |
| Add an offset... | Asks for a hexadecimal offset (`0x1000`, `-0x1000` or `1000h`) that is added to every address. |

The work runs as a background task with Cancel; one task runs per view at a
time. The report shows the file's name, format, SHA-256, line and symbol
counts, the mapping and its fit, the counts per outcome (named, automatic
names replaced, names from an earlier import replaced, already named the
same, user names kept, automatic names kept, imports kept, functions
created, data variables defined, tags), and
tables of kept names, symbols outside the view, aliases, overlays and
warnings (long tables are cut, and the report says how many rows there are).
When more automatic names would change than already agree (both more than
10), it warns that the map may not match this build. A firmware image loaded
without its RAM shows RAM symbols as outside the view; add a segment for the
RAM and import again.

### Formats

| `map_import.format` | Reads |
|---|---|
| `auto` | Detects the format from the file (the default). |
| `msvc` | Microsoft LINK `/MAP` files. |
| `gnu-ld` | GNU ld `-Map` files. |
| `lld` | LLVM lld `-Map` files for ELF targets and lld-link `/lldmap` files. |
| `armlink` | Arm Compiler armlink (Keil MDK) map files. |
| `iar` | IAR ILINK map files. |
| `ti` | TI linker map files. |
| `splat` | splat `symbol_addrs.txt` files. |
| `dtk` | decomp-toolkit `symbols.txt` files. |
| `list` | Plain symbol lists (`nm`, `System.map`, n64sym, Project64 `.sym`, Ghidra ImportSymbolsScript). |

Formats that other tools read are recognized and declined with a pointer to
them: Delphi and C++Builder detailed maps (Delphinja), CodeWarrior maps (the
GameCube symbol map loader, or decomp-toolkit's `symbols.txt`) and x64dbg
databases (x64dbgbinja). Open Watcom maps are recognized and declined. Symbol
Map Import registers no debug-info parser of its own, so a Delphi map that
Delphinja applies is not applied a second time.

### Scripting

Every import adds a record to the view metadata under `map_import.state`
(`format` is `map-import-state` and `version` is `1`; treat anything else as
absent). It keeps the last 16 imports: file base name, SHA-256, format,
mapping and counts, never a path:

```python
state = bv.query_metadata("map_import.state")
state["imports"][-1]["sha256"], state["imports"][-1]["counts"]
```

A second key, `map_import.names`, holds 8-byte digests of the (address,
name) pairs imports applied, as raw bytes; it is how a later import tells
the names it may update from names you gave. A digest only matches while
the name it was made from is still at its address. The key keeps at most
4,000,000 digests, those of the latest import first; when older ones no
longer fit, or the key cannot be stored, the log and the report say so, and a
later import keeps those names as yours.

The same import runs from a script or headless Binary Ninja through
`run_import(bv, path, dry_run=False, offset=None, as_listed=False)` in the
plugin's `map_import/plugin.py`; it returns a summary with the counts and the
Markdown report, and raises an error for a file it cannot read. Binary Ninja
loads the plugin under the name of its folder, so look the module up:

```python
import sys

plugin = next(module for name, module in sys.modules.items() if name.endswith("map_import.plugin"))
summary = plugin.run_import(bv, "app.map", dry_run=True)
summary["strategy"], summary["fit"], summary["counts"]
```

The reading and planning in `map_import/core/` work without Binary Ninja
(`analyze` in `map_import/core/importer.py`).

## Settings

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `map_import.createFunctions` | Create functions | true | Create a function at every code symbol that has none (Thumb functions on the Thumb platform). |
| `map_import.defineVariables` | Define data variables | true | Define a data variable at every data symbol with a stated size or type, where the view has none. |
| `map_import.replaceAutoNames` | Replace automatic names | true | Replace names that analysis or the loader made. |
| `map_import.includeLocalSymbols` | Import local symbols | true | Also import local (static) symbols, such as the Static symbols of a Microsoft map. |
| `map_import.tagKeptNames` | Tag kept names | true | Tag every address whose own name was kept although the map names it differently. |
| `map_import.demangle` | Demangle names | true | Demangle mangled names with the demanglers Binary Ninja has (the raw name is kept too). |
| `map_import.format` | Map format | auto | The reader to use (see Formats); leave it on auto unless detection picks the wrong one. |
| `map_import.showReport` | Show report | true | Show the report after an import (a preview always shows it). |

## Limitations

- GNU ld maps carry no Thumb information (they print Thumb functions at the
  even address): their Arm functions are created on the view's platform, so
  load Cortex-M images with the thumb2 platform. GNU ld lists global symbols
  only and gives exact sizes only for symbols in an input section named
  after them and for `COMMON` blocks.
- lld maps do not say whether a symbol is local, so every lld symbol is
  imported as global and `map_import.includeLocalSymbols` does not filter
  them.
- TI C2000 addresses are taken as listed (16-bit words); program page 0 and
  data page 1 decide a symbol's kind, but both land at the same addresses in
  the view. Overlays (splat `rom:`/`segment:` keys that differ at one
  address) are reported, not applied.
- In every address mode, a Microsoft map without the `Rva+Base` column needs
  the view's section names (or the same number of sections) to place its
  `segment:offset` locations, and an offset you type does not move them.
- decomp-toolkit `symbols.txt` files of REL modules list section-relative
  addresses (`.text:0x00000000`); they are taken as absolute addresses, so
  only the main DOL's file is placed correctly.
- Do not edit the view while an import is being applied: the run is one
  undo step, and Cancel (or Undo) also takes back changes made in the view
  during it.
- Besides the declined formats listed under Formats, Borland 16-bit and NE
  maps, the native Dolphin and PCSX2 map formats, Apple ld64 maps, IDR maps
  and UniSymbol CSV files are not read.
- Demangling depends on the demanglers Binary Ninja has; names it does not
  demangle are applied as they are. Names longer than 1024 characters, or
  with more than 16 repeats of one character in a row or more than 256
  nesting characters, are not handed to the demanglers.
- Data variables are created only where the file states a size or a type;
  sizes over 16 MiB or past the end of a segment are not used.

## Prior art

Symbol Map Import builds on formats and ideas from these projects, with thanks:

- [Delphinja](https://github.com/psifertex/delphinja) by psifertex (Jordan Wiens), MIT license: registers a "Delphi MAP" debug-info parser for detailed Delphi maps and ships a Borland demangler. Symbol Map Import does not read Delphi or C++Builder detailed maps; when it sees one it says so and points to Delphinja.
- [Delphi Mapper](https://github.com/CTM1/BinjaDelphiMapper) by CTM1, MIT license: renames Delphi functions from .map files produced by IDR.
- [GameCube symbol map loader](https://github.com/PistonMiner/binaryninja-gc-load-map) by PistonMiner, MIT license: loads CodeWarrior GameCube and Wii .map files. Symbol Map Import does not read CodeWarrior maps; it reads the symbols.txt files that decomp-toolkit writes from them.
- [kallsyms](https://github.com/zznop/bn-kallsyms) by zznop (Brandon Miller), MIT license declared in its plugin.json: applies /proc/kallsyms output to a kernel database. The plain-list reader here accepts the same `address type name` lines.
- [x64dbgbinja](https://github.com/x64dbg/x64dbgbinja) by the x64dbg project, MIT license: imports and exports x64dbg JSON databases, which Symbol Map Import does not read.
- [binja_unisymbol](https://github.com/redthing1/binja_unisymbol) by redthing1, MIT license: exchanges symbols as CSV between Ghidra, IDA and Binary Ninja.
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra)'s MapLoader and ImportSymbolsScript by the National Security Agency, Apache-2.0 license: read Microsoft MAP files and `name address [f|l]` symbol lists. The plain-list reader here accepts the ImportSymbolsScript layout.
- [ida-pro-loadmap](https://github.com/mefistotelis/ida-pro-loadmap) by mefistotelis (also forked by emoose), no license file: loads VC, Borland, DeDe, GCC and IDA maps into IDA Pro.
- [ida-map-loader](https://github.com/michal-kapala/ida-map-loader) by michal-kapala, MIT license: loads MAP file symbols into IDA.
- [mapfile_parser](https://github.com/Decompollaborate/mapfile_parser) by Decompollaborate, MIT license: a map parsing library for decompilation projects.
- [splat](https://github.com/ethteck/splat) by ethteck (MIT license) defines symbol_addrs.txt, [decomp-toolkit](https://github.com/encounter/decomp-toolkit) by encounter (MIT or Apache-2.0) defines symbols.txt, and [n64sym](https://github.com/shygoo/n64sym) by shygoo (MIT license) writes the address/name and Project64 lists read here.
- In this suite, [Symbol Exporter](https://github.com/y637F9QQ2x/symbol-exporter) writes Microsoft-style maps that this importer reads back, and [Legacy Demangler](https://github.com/y637F9QQ2x/legacy-demangler) is used automatically through Binary Ninja's demangler API when it is installed.

No code from these projects is used; this implementation follows the public documentation of each format (Microsoft LINK /MAP, the GNU ld and LLVM lld manuals, the Arm Compiler armlink, IAR ILINK and TI linker user guides, and the splat documentation) and the layouts these tools write. Symbol Map Import is not affiliated with or endorsed by any of these projects or by Vector 35.

## Development

The core in `map_import/core/` uses only the Python standard library. The
tests replace Binary Ninja with a stand-in of its Python API
(`tests/fake_binaryninja`), so no Binary Ninja installation is needed:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/
python -m coverage report
```

Every map and list the tests read is generated by `tests/mapfixtures.py`;
the repository holds no sample maps. A seeded fuzz test runs the whole
pipeline on mutated maps, with and without format detection; each reader
receives at least 2000 mutated inputs, and the symbol-list reader 2000 more
per list layout. Scale tests feed every reader hostile constructs of 1 to
7 MB each (interleaved tables, repeated headings, padding, very long lines
of format characters, long names shared by many symbols) and check
functional limits (results, counts of the work done) and traced memory.
CPU time depends on the machine, so the CPU-time bounds of the scale tests
and the per-case and per-module CPU budgets of the fuzz tests are asserted
only with `MAP_IMPORT_PERF=1`. Tests that need something outside the
repository are skipped unless an environment variable turns them on:

| Variable | Effect |
|---|---|
| `BN_PYTHON_API` | Binary Ninja's `python` directory: the API conformance test compares the stand-in and the plugin's calls with its sources (the usual install locations are tried without it). |
| `MAP_IMPORT_TOOLCHAIN` | `1`: builds a small C program with the tool chains on `PATH` (gcc with GNU ld, clang with lld and lld-link, arm-none-eabi-gcc, mingw-w64 gcc, MSVC) and compares their maps with `nm -S`. |
| `MAP_IMPORT_SAMPLES` | A directory: reads every file that has a `<name>.expect.json` sidecar and checks the format and the listed symbols. |
| `MAP_IMPORT_PERF` | `1`: also asserts the CPU-time budgets of the fuzz and scale tests, and parses and plans a synthetic GNU ld map with 2,000,000 symbols and a Microsoft map with 1,000,000 lines within time and memory bounds. |

## License

Third-party material and credits, with thanks:

- `.github/workflows/release.yml` is the release workflow of
  [Vector35/sample_plugin](https://github.com/Vector35/sample_plugin) (MIT license), copied
  unmodified as its header invites; its notice is in `.github/PROVENANCE.md`.
- The stand-in in `tests/fake_binaryninja/` was written for these tests and contains no code
  of Binary Ninja, but it repeats names, signatures and enumeration values of the Binary
  Ninja Python API ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api),
  MIT license, Copyright (c) 2015-2026 Vector 35 Inc); its notice is in
  `tests/fake_binaryninja/PROVENANCE.md`.
- The tests contain no third-party maps or data: every fixture is generated by the tests.

MIT, see [LICENSE](LICENSE).
