"""Reports (Markdown and plain text) and what the view's metadata keeps: the import history and applied names."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from itertools import chain, islice
from types import MappingProxyType
from typing import AbstractSet, Any, Dict, FrozenSet, Iterable, List, Optional, Tuple

from .importer import Analysis
from .model import clean_name
from .plan import Tally

__all__ = ["METADATA_FORMAT", "METADATA_KEY", "METADATA_VERSION", "NAMES_KEY", "ReportContext", "decode_names",
           "encode_names", "encode_names_counted", "markdown_report", "md_escape", "merge_state", "name_digest",
           "plain", "plaintext_report", "previous_import", "replaced_records", "state_record"]

METADATA_KEY = "map_import.state"
METADATA_FORMAT = "map-import-state"
METADATA_VERSION = 1
#: Metadata key of the names imports applied: packed 8-byte digests of (address, name), in no particular order.
NAMES_KEY = "map_import.names"
#: Most applied-name digests kept (32 MiB of metadata).
MAX_NAME_DIGESTS = 4_000_000
_DIGEST_BYTES = 8
#: Digests packed by one C-level ``join``.
_PACK_CHUNK = 65536
#: Import records kept in the view's metadata.
MAX_RECORDS = 16
MAX_KEPT_ROWS = 200
MAX_OUTSIDE_ROWS = 50
MAX_ALIAS_ROWS = 50
MAX_WARNING_ROWS = 100
#: Longest name shown in a report cell.
MAX_SHOWN = 200
_MD_SPECIAL = "\\`*_[]<>|#"
_OUTCOME_LABELS = (
    ("name", "Named (no name before)"),
    ("rename-auto", "Automatic names replaced"),
    ("rename-import", "Names from an earlier import replaced"),
    ("unchanged", "Already named the same"),
    ("kept-user", "User names kept"),
    ("kept-auto", "Automatic names kept"),
    ("kept-import", "Imports kept"),
)
_WHY = MappingProxyType({"kept-user": "user name", "kept-auto": "automatic name (replacing is off)",
                         "kept-import": "import"})


@dataclass(frozen=True, slots=True)
class ReportContext:
    """How the run ended, for the report's opening sentence."""

    title: str
    file_name: str
    dry_run: bool = False
    applied: bool = False
    refused: bool = False
    cancelled: bool = False
    reverted: bool = False
    previous: Optional[Dict[str, Any]] = None
    notes: Tuple[str, ...] = ()


def plain(text: object, limit: int = 1024) -> str:
    """``text`` on one line without control or format characters, cut to ``limit`` characters."""
    cleaned, truncated = clean_name(str(text)[:limit * 4 + 16], limit)
    return cleaned + ("..." if truncated else "")


def md_escape(text: object, limit: int = MAX_SHOWN) -> str:
    """``text`` (from the map) as inert Markdown on one line."""
    return "".join("\\" + char if char in _MD_SPECIAL else char for char in plain(text, limit))


def _hex(value: Optional[int]) -> str:
    return "-" if value is None else f"{value:#x}"


def _delta(value: int) -> str:
    return f"{value:+#x}"


def _percent(value: float) -> str:
    return f"{100.0 * value:.1f}%"


def mismatch(tally: Tally) -> bool:
    """Whether renamed automatic names outnumber agreeing ones, both above 10: the map may be for another build."""
    renamed = tally.counts.get("rename-auto", 0)
    agreeing = tally.counts.get("unchanged", 0)
    return renamed > 10 and agreeing > 10 and renamed > agreeing


def _opening(analysis: Analysis, tally: Tally, context: ReportContext) -> str:
    plan = analysis.plan
    if context.cancelled:
        if context.reverted or not context.applied:
            return "The import was cancelled; nothing was changed (every change of this run was undone)."
        return "The import was cancelled; the changes made so far are kept (use Undo to revert them)."
    if context.refused:
        return (f"Nothing was changed: no address mapping fits well enough (the highest-scoring one places "
                f"{_percent(analysis.mapping.inside)} of the sampled symbols in the view). Import again with "
                f"'As listed in the file' or 'Add an offset...' to apply the map anyway.")
    if context.dry_run:
        return (f"Preview only: nothing was changed. An import would handle {len(plan.items)} addresses as listed "
                f"below.")
    return f"Imported {len(plan.items)} addresses from {context.file_name}; the changes are one undo step."


def _overview(analysis: Analysis, context: ReportContext) -> List[Tuple[str, str]]:
    parsed = analysis.parsed
    stats = parsed.stats
    plan = analysis.plan
    mapping = analysis.mapping
    rows = [
        ("File", context.file_name),
        ("Format", f"{analysis.detection.title} ({'; '.join(analysis.detection.evidence)})"),
        ("SHA-256", analysis.sha256),
        ("Lines", f"{stats.lines} read, {stats.skipped} skipped, {stats.long_lines} over-long"),
        ("Symbols", f"{len(parsed.symbols)} listed ({stats.locals} local), {stats.constants} link-time constants "
                    f"skipped, {stats.truncated_names} names shortened"
                    + (f", {stats.cleaned_names} names with control or format characters removed"
                       if stats.cleaned_names else "")),
        ("Address mapping", f"{mapping.strategy} ({mapping.detail}), delta {_delta(mapping.delta)}"),
        ("Fit", f"{_percent(mapping.inside)} of {mapping.sampled} sampled symbols in the view, "
                f"{_percent(mapping.code_ok)} of sampled functions in executable segments"),
        ("In the view", f"{len(plan.items)} addresses ({plan.aliases_total} more names at the same addresses)"),
        ("Not applied", f"{plan.outside} outside the view, {plan.unresolved} with an unresolved segment, "
                        f"{plan.overlay_conflicts} overlay addresses, {plan.dropped_locals} local symbols left out"),
        ("Functions outside code", f"{plan.downgraded} named as labels"),
    ]
    if parsed.preferred_base is not None:
        rows.insert(5, ("Preferred load address", _hex(parsed.preferred_base)))
    return rows


def _changes(tally: Tally, context: ReportContext) -> List[Tuple[str, str]]:
    rows = [(label, str(tally.counts.get(key, 0))) for key, label in _OUTCOME_LABELS]
    verb = "to create" if context.dry_run else "created"
    rows += [(f"Functions {verb}", str(tally.functions)),
             (f"Data variables {'to define' if context.dry_run else 'defined'}", str(tally.variables)),
             (f"Tags {'to add' if context.dry_run else 'added'}", str(tally.tags)),
             ("Errors (see the log)", str(tally.errors))]
    return rows


def _messages(analysis: Analysis, tally: Tally, context: ReportContext) -> List[str]:
    messages = []
    if mismatch(tally):
        messages.append(f"{tally.counts['rename-auto']} automatic names differ from the map and only "
                        f"{tally.counts['unchanged']} agree: the map may not match this build.")
    if context.previous is not None:
        messages.append("This file was imported into this view before (same SHA-256).")
    cleaned = analysis.parsed.stats.cleaned_names
    if cleaned:
        messages.append(f"{cleaned} names in the file contained control or format characters, which were removed; "
                        f"two names that differ only in such characters become the same name.")
    if analysis.plan.outside:
        messages.append("Some symbols lie outside the view. If the map lists memory the view does not map (for "
                        "example RAM with .data and .bss in firmware), add a segment for it and import again.")
    messages.extend(context.notes)
    return messages


def _sections(analysis: Analysis, tally: Tally) -> List[Tuple[str, List[str], List[List[str]], int]]:
    """``(heading, header, rows, total)`` of every table after the overview."""
    plan = analysis.plan
    tables = []
    if not analysis.certain:
        rows = [[c.strategy, _delta(c.delta), _percent(c.inside), _percent(c.code_ok), c.detail]
                for c in analysis.candidates]
        tables.append(("Address mappings tried", ["Strategy", "Delta", "In the view", "Functions in code", "Detail"],
                       rows, len(rows)))
    if tally.kept:
        rows = [[_hex(address), name, existing, _WHY.get(outcome, outcome)]
                for address, name, existing, outcome in tally.kept[:MAX_KEPT_ROWS]]
        total = sum(tally.counts.get(key, 0) for key in ("kept-user", "kept-auto", "kept-import"))
        tables.append(("Kept names", ["Address", "Name in the map", "Name kept", "Why"], rows, total))
    if plan.outside_examples:
        rows = [[name, _hex(address)] for name, address in plan.outside_examples[:MAX_OUTSIDE_ROWS]]
        tables.append(("Outside the view", ["Name", "Mapped address"], rows, plan.outside))
    if plan.alias_examples:
        totals = plan.alias_totals
        rows = [[_hex(address), name, _alias_cell(names, totals[index] if index < len(totals) else len(names))]
                for index, (address, name, names) in enumerate(plan.alias_examples[:MAX_ALIAS_ROWS])]
        tables.append(("Several names at one address", ["Address", "Name used", "Other names"], rows,
                       sum(1 for item in plan.items if item.aliases)))
    if plan.overlay_examples:
        rows = [[_hex(address), ", ".join(names)] for address, names in plan.overlay_examples[:MAX_ALIAS_ROWS]]
        tables.append(("Overlays (not applied)", ["Address", "Names"], rows, plan.overlay_conflicts))
    warnings = list(analysis.warnings) + list(analysis.parsed.warnings)
    if warnings:
        rows = [[text] for text in warnings[:MAX_WARNING_ROWS]]
        tables.append(("Warnings", ["Warning"], rows, len(warnings) + analysis.parsed.warnings_dropped))
    return tables


def _alias_cell(names: Tuple[str, ...], total: int) -> str:
    """The other names at one address, with "(+N more)" when the plan lists only the first of ``total``.

    The names are cut so that the cell, suffix included, fits :data:`MAX_SHOWN`
    and the suffix survives the cell's own cut.
    """
    shown = ", ".join(names)
    more = total - len(names)
    if more <= 0:
        return shown
    suffix = f" (+{more} more)"
    return plain(shown, MAX_SHOWN - len(suffix) - len("...")) + suffix


def markdown_report(analysis: Analysis, tally: Tally, context: ReportContext) -> str:
    lines = [f"# {md_escape(context.title)}", "", md_escape(_opening(analysis, tally, context), 2048), "",
             "| Item | Value |", "|---|---|"]
    lines += [f"| {md_escape(key)} | {md_escape(value, 2048)} |" for key, value in _overview(analysis, context)]
    lines += ["", "## Planned changes" if context.dry_run else "## Changes", "", "| Change | Count |", "|---|---|"]
    lines += [f"| {md_escape(key)} | {value} |" for key, value in _changes(tally, context)]
    lines.append("")
    for message in _messages(analysis, tally, context):
        lines += [f"> {md_escape(message, 2048)}", ""]
    for heading, header, rows, total in _sections(analysis, tally):
        lines += [f"## {md_escape(heading)}", ""]
        if total > len(rows):
            lines += [f"The first {len(rows)} of {total} are listed.", ""]
        lines += ["| " + " | ".join(md_escape(cell) for cell in header) + " |",
                  "|" + "---|" * len(header)]
        lines += ["| " + " | ".join(md_escape(cell) for cell in row) + " |" for row in rows]
        lines.append("")
    return "\n".join(lines)


def plaintext_report(analysis: Analysis, tally: Tally, context: ReportContext) -> str:
    title = plain(context.title)
    lines = [title, "=" * min(len(title), 80), "", plain(_opening(analysis, tally, context), 2048), ""]
    lines += [f"{key}: {plain(value, 2048)}" for key, value in _overview(analysis, context)]
    lines += ["", "Planned changes:" if context.dry_run else "Changes:"]
    lines += [f"  {key}: {value}" for key, value in _changes(tally, context)]
    for message in _messages(analysis, tally, context):
        lines += ["", plain(message, 2048)]
    for heading, header, rows, total in _sections(analysis, tally):
        lines += ["", f"{heading}:" if total <= len(rows) else f"{heading} (first {len(rows)} of {total}):"]
        lines.append("  " + " | ".join(header))
        lines += ["  " + " | ".join(plain(cell, MAX_SHOWN) for cell in row) for row in rows]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- view metadata


def state_record(analysis: Analysis, tally: Tally, file_name: str, *, applied: bool) -> Dict[str, Any]:
    """One import, as stored in the view's metadata (base name and SHA-256 only, never a path)."""
    return {
        "file": plain(file_name, 256),
        "sha256": analysis.sha256,
        "format": analysis.detection.dialect,
        "strategy": analysis.mapping.strategy,
        "delta": _delta(analysis.mapping.delta),
        "symbols": len(analysis.parsed.symbols),
        "addresses": len(analysis.plan.items),
        "applied": bool(applied),
        "counts": {key: int(tally.counts.get(key, 0)) for key, _label in _OUTCOME_LABELS},
        "functions": tally.functions,
        "variables": tally.variables,
        "tags": tally.tags,
        "errors": tally.errors,
    }


def _current(state: Any) -> bool:
    if not isinstance(state, dict) or state.get("format") != METADATA_FORMAT:
        return False
    version = state.get("version")
    return isinstance(version, int) and not isinstance(version, bool) and 1 <= version <= METADATA_VERSION


def _valid_record(record: Any) -> bool:
    if not isinstance(record, dict):
        return False
    digest = record.get("sha256")
    return (isinstance(digest, str) and len(digest) == 64 and not digest.strip("0123456789abcdef")
            and isinstance(record.get("file"), str) and len(record["file"]) <= 1024)


def _records(state: Any) -> List[Dict[str, Any]]:
    if not _current(state):
        return []
    imports = state.get("imports")
    if not isinstance(imports, list):
        return []
    kept = [record for record in imports[-MAX_RECORDS * 4:] if _valid_record(record)]
    return kept[-MAX_RECORDS:]


def merge_state(old: Any, record: Dict[str, Any]) -> Dict[str, Any]:
    """The metadata after adding ``record``: the last 16 imports.

    Missing, corrupt, foreign or newer data is ignored (and so replaced).
    """
    records = _records(old)[-(MAX_RECORDS - 1):]
    records.append(dict(record))
    return {"format": METADATA_FORMAT, "version": METADATA_VERSION, "imports": records}


def replaced_records(old: Any) -> Optional[int]:
    """How many stored import records :func:`merge_state` discards because ``old`` cannot be read as this
    version's history (damaged, foreign or written by a newer version), or ``None`` when nothing is lost.

    ``None`` too when ``old`` is absent (``None``, the first import) or a readable history (an empty one
    included); ``0`` when the stored value is unreadable and holds no recognizable records.
    """
    if old is None or _records(old):
        return None
    imports = old.get("imports") if isinstance(old, dict) else None
    if _current(old) and isinstance(imports, list) and not imports:
        return None
    return len(imports) if isinstance(imports, list) else 0


def previous_import(state: Any, sha256: str) -> Optional[Dict[str, Any]]:
    """The latest stored import of the file with this SHA-256, or ``None``."""
    for record in reversed(_records(state)):
        if record.get("sha256") == sha256:
            return record
    return None


# --------------------------------------------------------------------------- applied names


def name_digest(address: int, name: str) -> bytes:
    """An 8-byte digest of ``name`` applied at ``address`` (the same on every machine and run)."""
    if isinstance(address, bool) or not isinstance(address, int) or not isinstance(name, str):
        raise TypeError("name_digest needs an int address and a str name")
    text = f"{address & ((1 << 64) - 1):x}\x00{name}".encode("utf-8", "surrogatepass")
    return hashlib.blake2b(text, digest_size=_DIGEST_BYTES, person=b"map-import").digest()


def decode_names(value: Any) -> FrozenSet[bytes]:
    """The digests stored under :data:`NAMES_KEY`; anything that is not packed digests counts as none.

    At most :data:`MAX_NAME_DIGESTS` are read; a trailing partial digest is ignored.
    """
    if isinstance(value, (bytearray, memoryview)):
        value = bytes(value)
    if not isinstance(value, bytes):
        return frozenset()
    end = min(len(value) - len(value) % _DIGEST_BYTES, MAX_NAME_DIGESTS * _DIGEST_BYTES)
    view = memoryview(value)
    return frozenset(bytes(view[start:start + _DIGEST_BYTES]) for start in range(0, end, _DIGEST_BYTES))


def encode_names(digests: AbstractSet[bytes], added: Iterable[bytes] = (), removed: AbstractSet[bytes] = frozenset()
                 ) -> bytes:
    """Packed digests, as :func:`encode_names_counted` gives them (without the count of digests left out)."""
    return encode_names_counted(digests, added, removed)[0]


def encode_names_counted(digests: AbstractSet[bytes], added: Iterable[bytes] = (),
                         removed: AbstractSet[bytes] = frozenset()) -> Tuple[bytes, int]:
    """Packed digests: ``added``, then ``digests`` without ``removed`` (in no particular order; at most
    :data:`MAX_NAME_DIGESTS`), and how many digests the cap left out.

    The newly added digests are kept first when the cap is reached; the
    count tells the caller how many digests were dropped (some may stand for
    names no longer applied; a later import keeps the names of the others as
    user names).  Nothing
    is sorted, and the digests are packed :data:`_PACK_CHUNK` at a time, so
    no single C-level call runs over the whole set (millions of digests).
    """
    fresh = {d for d in added if isinstance(d, bytes) and len(d) == _DIGEST_BYTES}
    kept = (d for d in digests if d not in removed and d not in fresh and len(d) == _DIGEST_BYTES)
    chosen = chain(islice(fresh, MAX_NAME_DIGESTS), islice(kept, max(0, MAX_NAME_DIGESTS - len(fresh))))
    chunks = list(iter(lambda: b"".join(islice(chosen, _PACK_CHUNK)), b""))
    dropped = max(0, len(fresh) - MAX_NAME_DIGESTS) + sum(1 for _digest in kept)
    return b"".join(chunks), dropped

