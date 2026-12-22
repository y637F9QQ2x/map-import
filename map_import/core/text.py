"""Bounded text decoding: encoding sniffing, windowed line splitting and number parsing.

The input is never decoded or split in one piece.  :func:`iter_lines` walks a
``memoryview`` in windows (1 MiB by default) through an incremental decoder,
so no single C-level call runs over a large buffer, and a line longer than
the cap is skipped without being buffered past it.  The lines of a window are
handed out in runs of at most 4096 (one cancellation poll between two runs),
so reading costs no Python work per line.
"""

from __future__ import annotations

import codecs
from dataclasses import dataclass, fields
from itertools import chain, compress, count, islice, repeat
from operator import gt, itemgetter
from typing import Callable, Iterable, Iterator, List, Optional, Tuple

from .errors import AnalysisCancelled, LimitError, ParseError

__all__ = ["Limits", "head_lines", "iter_lines", "parse_dec", "parse_hex", "parse_int", "parse_offset",
           "sniff_encoding"]

#: Bytes of the head that :func:`sniff_encoding` looks at.
SNIFF_BYTES = 64 * 1024
#: Lines between two cancellation polls.
POLL_LINES = 4096
#: The UTF-8 bytes of U+FFFD, which a file may hold as text (so it is no replacement).
_FFFD_UTF8 = "\ufffd".encode("utf-8")
#: Longest numeric token accepted at all (leading zeros included).
MAX_TOKEN = 40
_HEX = "0123456789abcdefABCDEF"
_DEC = "0123456789"


@dataclass(frozen=True, slots=True)
class Limits:
    """Every hard cap of an import; tests inject tiny values to drive each one."""

    max_input_bytes: int = 256 * 1024 * 1024
    window: int = 1024 * 1024
    max_line_chars: int = 65536
    max_lines: int = 16_000_000
    #: About 500 bytes per symbol while an import is planned: two million symbols stay near 1 GiB.
    max_symbols: int = 2_000_000
    max_sections: int = 65536
    max_name_chars: int = 4096
    max_var_size: int = 16 * 1024 * 1024
    max_warnings: int = 100
    detect_lines: int = 4000
    detect_bytes: int = 1024 * 1024
    sample: int = 20000

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"Limits.{item.name} must be a positive integer")


def sniff_encoding(head: bytes) -> str:
    """The codec to decode a file that starts with ``head``.

    A UTF-8 BOM gives ``utf-8-sig``; a UTF-16 BOM gives ``utf-16`` (the codec
    consumes the BOM); a NUL in every other byte gives ``utf-16-le`` or
    ``utf-16-be``; strict UTF-8 on the first 64 KiB gives ``utf-8``; anything
    else is read as ``latin-1``.  An 8-bit head with many NUL bytes is not
    text: :class:`ParseError`.
    """
    head = bytes(memoryview(head)[:SNIFF_BYTES])
    if head.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    sample = head[:4096]
    if len(sample) >= 4:
        even, odd = sample[0::2], sample[1::2]
        even_nul, odd_nul = even.count(0), odd.count(0)
        if odd_nul * 10 >= len(odd) * 7 and even_nul * 10 <= len(even):
            return "utf-16-le"
        if even_nul * 10 >= len(even) * 7 and odd_nul * 10 <= len(odd):
            return "utf-16-be"
    nul = head.count(0)
    if nul and nul * 100 > len(head):
        raise ParseError("not a text file (it holds many NUL bytes)")
    try:
        codecs.getincrementaldecoder("utf-8")("strict").decode(head, False)
    except UnicodeDecodeError:
        return "latin-1"
    return "utf-8"


def iter_lines(data, encoding: str, limits: Limits = Limits(),
               should_cancel: Optional[Callable[[], bool]] = None,
               progress: Optional[Callable[[int, int], None]] = None,
               on_replaced: Optional[Callable[[int], None]] = None) -> Iterator[Tuple[int, Optional[str]]]:
    """An iterator of ``(line number, text)`` for every line of ``data`` (1-based numbers).

    CRLF, LF and lone CR all end a line (a CR at the end of a window is held
    back until the next one shows whether an LF follows).  A line longer than
    ``limits.max_line_chars`` comes as ``(number, None)``.  More than
    ``limits.max_lines`` lines raise :class:`LimitError`; ``should_cancel``
    is asked before every window is decoded (so also inside very long
    lines) and every 4096 lines, and ``progress(done, total)`` is called
    after every window with byte counts.  Undecodable bytes become U+FFFD;
    for a UTF-8 codec, ``on_replaced(n)`` is called after every window in
    which ``n`` (> 0) such replacements were made (a U+FFFD the file itself
    holds is not counted).  Raises :class:`ValueError` for an
    unknown encoding and :class:`TypeError` for a buffer that is not flat
    bytes.
    """
    try:
        decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
    except LookupError:
        raise ValueError(f"unknown encoding {encoding!r}") from None
    view = memoryview(data)
    if view.ndim != 1 or view.itemsize != 1:
        raise TypeError("data must be a flat buffer of bytes")
    if on_replaced is not None and codecs.lookup(encoding).name not in ("utf-8", "utf-8-sig"):
        on_replaced = None
    return chain.from_iterable(_line_runs(view, decoder, limits, should_cancel, progress, on_replaced))


def _line_runs(view: memoryview, decoder: codecs.IncrementalDecoder, limits: Limits,
               should_cancel: Optional[Callable[[], bool]],
               progress: Optional[Callable[[int, int], None]],
               on_replaced: Optional[Callable[[int], None]] = None) -> Iterator[Iterable[Tuple[int, Optional[str]]]]:
    """The lines of :func:`iter_lines` in runs: each run is part of one window and ends where a poll is due.

    A run pairs a ``range`` of line numbers with a slice of the window's split
    text in C (``zip``), so a file of millions of short lines is handed out
    without Python work per line.  The line that is still open at the end of
    a window is kept in ``pending`` (at most ``max_line_chars`` characters)
    until a later window ends it.  ``on_replaced`` gets the number of U+FFFD
    the decoder made in a window: those in the text minus the encoded U+FFFD
    whose last byte is in the window (each one is counted in exactly one
    window, also when the window boundary splits it).
    """
    total = len(view)
    window = limits.window
    max_chars = limits.max_line_chars
    max_lines = limits.max_lines
    pending: List[str] = []
    pending_len = 0
    overlong = False
    carry_cr = False
    line_no = 0
    pos = 0
    while True:
        if should_cancel is not None and should_cancel():
            raise AnalysisCancelled("cancelled while reading the file")
        final = pos + window >= total
        text = decoder.decode(bytes(view[pos:pos + window]), final)
        if on_replaced is not None and "\ufffd" in text:
            replaced = text.count("\ufffd") - bytes(view[max(0, pos - 2):pos + window]).count(_FFFD_UTF8)
            if replaced > 0:
                on_replaced(replaced)
        pos = min(total, pos + window)
        if carry_cr:
            text = "\r" + text
            carry_cr = False
        if not final and text.endswith("\r"):
            text = text[:-1]
            carry_cr = True
        if "\r" in text:
            text = text.replace("\r\n", "\n").replace("\r", "\n")
        parts: list = text.split("\n")
        del text
        tail = parts.pop()  # the line still open at the end of this window
        if parts:
            # The first part ends the line that was open; the others are whole lines of this window, and the
            # over-long ones among them (at most window / max_line_chars) are found in C and replaced by None.
            first = parts[0]
            if overlong or pending_len + len(first) > max_chars:
                parts[0] = None
            elif pending:
                pending.append(first)
                parts[0] = "".join(pending)
            for index in list(compress(count(1), map(gt, map(len, islice(parts, 1, None)), repeat(max_chars)))):
                parts[index] = None
            pending = []
            pending_len = 0
            overlong = False
            start = 0
            while start < len(parts):
                if line_no >= max_lines:
                    raise LimitError(f"the file has more than {max_lines} lines")
                end = min(len(parts), start + POLL_LINES - line_no % POLL_LINES, start + max_lines - line_no)
                yield zip(range(line_no + 1, line_no + 1 + end - start), parts[start:end])
                line_no += end - start
                start = end
                if should_cancel is not None and line_no % POLL_LINES == 0 and should_cancel():
                    raise AnalysisCancelled("cancelled while reading the file")
        if tail and not overlong:
            if pending_len + len(tail) > max_chars:
                overlong = True
                pending = []
                pending_len = 0
            else:
                pending.append(tail)
                pending_len += len(tail)
        if progress is not None:
            progress(pos, total)
        if final:
            break
    if pending or overlong:
        if line_no >= max_lines:
            raise LimitError(f"the file has more than {max_lines} lines")
        yield ((line_no + 1, None if overlong else "".join(pending)),)


def head_lines(data, encoding: str, limits: Limits = Limits()) -> List[Optional[str]]:
    """The first ``limits.detect_lines`` lines of the first ``limits.detect_bytes`` bytes (for detection)."""
    head = memoryview(data)[:limits.detect_bytes]
    return list(islice(map(itemgetter(1), iter_lines(head, encoding, limits)), limits.detect_lines))


def parse_hex(token: str, max_digits: int = 16, suffix: bool = True) -> Optional[int]:
    """A hexadecimal token (bare, ``0x`` prefix or, when ``suffix`` is true, ``h`` suffix) as an int, or ``None``.

    Tokens over 40 characters and values with more than ``max_digits``
    significant digits are rejected, so no big-number work happens.
    """
    if not token or len(token) > MAX_TOKEN:
        return None
    text = token
    if text[:2] in ("0x", "0X"):
        text = text[2:]
    elif suffix and text[-1] in "hH":
        text = text[:-1]
    # ``strip`` removes only hex digits, so anything left over is a character that is not one.
    if not text or text.strip(_HEX) or len(text.lstrip("0")) > max_digits:
        return None
    return int(text, 16)


def parse_dec(token: str, max_digits: int = 20) -> Optional[int]:
    """An unsigned decimal token as an int, or ``None`` (ASCII digits only, at most ``max_digits``)."""
    if not token or len(token) > MAX_TOKEN or token.strip(_DEC) or len(token.lstrip("0")) > max_digits:
        return None
    return int(token, 10)


def parse_int(token: str) -> Optional[int]:
    """``0x``-prefixed hexadecimal or plain decimal, or ``None``."""
    if token[:2] in ("0x", "0X"):
        return parse_hex(token)
    return parse_dec(token)


def parse_offset(text: str) -> int:
    """A signed hexadecimal offset typed by the user (``0x1000``, ``-0x1000``, ``1000h``, surrounding spaces).

    Raises :class:`ParseError` when ``text`` is not one.
    """
    if not isinstance(text, str):
        raise TypeError("the offset must be text")
    value = text.strip()
    sign = 1
    if value and value[0] in "+-":
        sign = -1 if value[0] == "-" else 1
        value = value[1:].strip()
    number = parse_hex(value) if len(value) <= MAX_TOKEN else None
    if number is None:
        shown = text.strip()[:MAX_TOKEN]
        raise ParseError(f"{shown!r} is not a hexadecimal offset (examples: 0x1000, -0x1000, 1000h)")
    return sign * number
