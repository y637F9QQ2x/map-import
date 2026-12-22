"""The import pipeline without Binary Ninja: bytes and a view layout in, a plan out.

:func:`analyze` checks the size cap, sniffs the encoding, detects the
dialect (or takes the one the Format setting forces), parses, measures the
candidate address mappings, chooses one, resolves every symbol and builds
the plan.  The adapter and the tests call this one function.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

from .detect import DIALECTS, Detection, detect, parser_for, title_of
from .errors import AnalysisCancelled, LimitError, ParseError
from .model import Collector, ParsedMap
from .plan import Plan, PlanOptions, build_plan
from .rebase import AS_LISTED, AUTO, Mapping, MappingRequest, ViewLayout, candidates, choose, resolve
from .text import Limits, head_lines, iter_lines, sniff_encoding

__all__ = ["AS_LISTED", "AUTO", "Analysis", "analyze", "digest"]

Progress = Optional[Callable[[str], None]]
Cancel = Optional[Callable[[], bool]]


@dataclass(frozen=True, slots=True)
class Analysis:
    """Everything one import (or preview) decided, before the view is touched."""

    detection: Detection
    parsed: ParsedMap
    candidates: Tuple[Mapping, ...]
    mapping: Mapping
    certain: bool
    plan: Plan
    sha256: str
    warnings: Tuple[str, ...]
    request: MappingRequest = AUTO


def digest(data, window: int, should_cancel: Cancel = None) -> str:
    """SHA-256 of ``data``, fed in windows (with a cancellation poll between them)."""
    view = memoryview(data)
    hasher = hashlib.sha256()
    for start in range(0, len(view), window):
        if should_cancel is not None and should_cancel():
            raise AnalysisCancelled("cancelled while hashing the file")
        hasher.update(view[start:start + window])
    return hasher.hexdigest()


def _check_request(request: MappingRequest) -> Optional[int]:
    """The manual offset of ``request`` (``None`` for AUTO / AS_LISTED); rejects anything else."""
    if isinstance(request, bool):
        raise TypeError("the mapping request must be AUTO, AS_LISTED or an int offset")
    if isinstance(request, int):
        if not -(1 << 64) < request < (1 << 64):
            raise ValueError("the offset does not fit 64 bits")
        return request
    if request not in (AUTO, AS_LISTED):
        raise ValueError(f"unknown mapping request {request!r}")
    return None


def analyze(data, layout: ViewLayout, *, file_name: str = "", forced_format: str = "auto",
            mapping_request: MappingRequest = AUTO, options: PlanOptions = PlanOptions(), limits: Limits = Limits(),
            should_cancel: Cancel = None, progress: Progress = None) -> Analysis:
    """Read ``data`` (the file's bytes) and plan its import into ``layout``.

    Raises :class:`ParseError` (and its subclasses :class:`LimitError` and
    :class:`UnsupportedFormat`) for input it cannot or will not import, and
    :class:`AnalysisCancelled` when ``should_cancel`` says so.
    """
    manual = _check_request(mapping_request)
    if forced_format != "auto" and forced_format not in dict(DIALECTS):
        raise ValueError(f"unknown format {forced_format!r}")
    view = memoryview(data)
    if view.ndim != 1 or view.itemsize != 1:
        raise TypeError("data must be a flat buffer of bytes")
    size = len(view)
    if size > limits.max_input_bytes:
        raise LimitError(f"the file is larger than {limits.max_input_bytes} bytes")

    def say(text: str) -> None:
        if progress is not None:
            progress(text)

    say("Hashing the file")
    sha256 = digest(view, limits.window, should_cancel)
    encoding = sniff_encoding(view[:64 * 1024])
    head = head_lines(view, encoding, limits)
    if size <= limits.detect_bytes and not any(line and line.strip() for line in head):
        if any(line is None for line in head):
            raise ParseError(f"This file is not a symbol map: its lines are longer than {limits.max_line_chars} "
                             "characters.")
        raise ParseError("This file is not a symbol map: it is empty or holds only whitespace.")
    if forced_format == "auto":
        detection = detect(head)
    else:
        detection = Detection(forced_format, title_of(forced_format), 0.0, ("chosen in the Format setting",))
    collector = Collector(detection.dialect, detection.title, limits, should_cancel)

    def read_progress(done: int, total: int) -> None:
        say(f"Reading the {detection.title} ({100 * done // max(total, 1)}%)")

    replaced = [0]

    def count_replaced(number: int) -> None:
        replaced[0] += number

    lines = iter_lines(view, encoding, limits, should_cancel, read_progress, count_replaced)
    parser_for(detection.dialect)(lines, collector)
    parsed = collector.finish()
    if not parsed.symbols:
        raise ParseError(f"No symbols were found in this {detection.title} ({parsed.stats.lines} lines read, "
                         f"{parsed.stats.skipped} skipped, {parsed.stats.constants} link-time constants).")
    say(f"Mapping {len(parsed.symbols)} symbols onto the view")
    cands = candidates(parsed, layout, manual, limits, should_cancel)
    mapping, certain = choose(cands, mapping_request)
    resolved, unresolved = resolve(parsed, mapping, layout, should_cancel)
    say(f"Planning {len(resolved)} symbols")
    plan = build_plan(resolved, layout, options, unresolved=unresolved, limits=limits, should_cancel=should_cancel)
    del resolved  # the plan holds what is needed; drop the per-symbol wrappers before the report is built
    warnings = []
    if encoding not in ("utf-8", "utf-8-sig"):
        warnings.append(f"The file was read as {encoding}.")
    if replaced[0]:
        warnings.append(f"{replaced[0]} undecodable byte sequences were replaced with U+FFFD (names that contain it "
                        "differ from the file).")
    if parsed.stats.long_lines:
        warnings.append(f"{parsed.stats.long_lines} lines longer than {limits.max_line_chars} characters were "
                        "skipped.")
    return Analysis(detection, parsed, cands, mapping, certain, plan, sha256, tuple(warnings), mapping_request)
