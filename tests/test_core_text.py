from __future__ import annotations

import codecs
import random

import pytest

from map_import.core.errors import AnalysisCancelled, LimitError, ParseError
from map_import.core.text import (Limits, head_lines, iter_lines, parse_dec, parse_hex, parse_int, parse_offset,
                                  sniff_encoding)


def lines(data, encoding="utf-8", **limits):
    return list(iter_lines(data, encoding, Limits(**limits)))


def test_limits_validate_their_values():
    assert Limits().max_input_bytes == 256 * 1024 * 1024 and Limits().window == 1024 * 1024
    for bad in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            Limits(window=bad)


@pytest.mark.parametrize("head, expected", [
    (codecs.BOM_UTF8 + b"x = 1;", "utf-8-sig"),
    (codecs.BOM_UTF16_LE + "abc".encode("utf-16-le"), "utf-16"),
    (codecs.BOM_UTF16_BE + "abc".encode("utf-16-be"), "utf-16"),
    ("main 0x1000\n".encode("utf-16-le"), "utf-16-le"),
    ("main 0x1000\n".encode("utf-16-be"), "utf-16-be"),
    ("caf\u00e9 0x10\n".encode("utf-8"), "utf-8"),
    (b"caf\xe9 0x10\n", "latin-1"),
    (b"", "utf-8"),
    (b"ab", "utf-8"),
])
def test_sniff_encoding(head, expected):
    assert sniff_encoding(head) == expected


def test_sniff_rejects_binary_heads_and_tolerates_a_few_nuls():
    with pytest.raises(ParseError, match="not a text file"):
        sniff_encoding(b"\x7fELF\x02\x01\x01" + bytes(100) + b"\x01\x02\x03" * 10)
    assert sniff_encoding(b"a" * 300 + b"\x00" + b"b" * 300) == "utf-8"
    assert sniff_encoding(b"x" * 70000 + b"\xff") == "utf-8"  # only the first 64 KiB are checked


def test_line_endings_are_normalized():
    assert lines(b"a\r\nb\rc\nd") == [(1, "a"), (2, "b"), (3, "c"), (4, "d")]
    assert lines(b"a\n\nb\n") == [(1, "a"), (2, ""), (3, "b")]
    assert lines(b"") == [] and lines(b"\n") == [(1, "")]
    assert lines(b"trailing cr\r") == [(1, "trailing cr")]


def test_a_cr_split_across_a_window_boundary_is_one_line_ending():
    data = b"abcdef\r\nxyz\r\n"
    assert lines(data, window=7) == [(1, "abcdef"), (2, "xyz")]
    for window in range(1, len(data) + 2):
        assert lines(data, window=window) == [(1, "abcdef"), (2, "xyz")], window
    assert lines(b"abc\r" + b"def", window=4) == [(1, "abc"), (2, "def")]


def test_multibyte_characters_survive_window_boundaries():
    text = "\u00e9\u4e2d\U0001F600 name\n" * 3
    for window in range(1, 12):
        assert [t for _n, t in lines(text.encode("utf-8"), window=window)] == ["\u00e9\u4e2d\U0001F600 name"] * 3
    data = text.encode("utf-16")
    assert [t for _n, t in lines(data, "utf-16", window=3)] == ["\u00e9\u4e2d\U0001F600 name"] * 3


def test_invalid_bytes_are_replaced():
    assert lines(b"ab\xffcd\n") == [(1, "ab\ufffdcd")]


def _replacements(data, encoding="utf-8", **limits):
    counts = []
    result = list(iter_lines(data, encoding, Limits(**limits), on_replaced=counts.append))
    assert all(n > 0 for n in counts)
    return result, sum(counts)


def test_replacements_are_counted_in_every_window_split():
    real = "\ufffd".encode("utf-8")
    data = b"a" + real + b"\xe9b\n" + real + b"c\xff\xfe\n\xef\xbf" + real + b"\n"
    expected = list(iter_lines(data, "utf-8"))
    for window in range(1, len(data) + 2):
        result, replaced = _replacements(data, window=window)
        assert result == expected and replaced == 4, window
    assert _replacements(real * 5 + b"\n", window=2) == ([(1, "\ufffd" * 5)], 0)
    assert _replacements(codecs.BOM_UTF8 + b"x\x80\n", "utf-8-sig")[1] == 1


def test_replacements_are_not_reported_for_other_codecs():
    counts = []
    assert list(iter_lines(b"\xff\xfe", "latin-1", on_replaced=counts.append)) == [(1, "\u00ff\u00fe")]
    list(iter_lines(b"a\x00\x00\xd8", "utf-16-le", on_replaced=counts.append))
    assert counts == []


def test_over_long_lines_are_skipped_without_buffering():
    data = b"short\n" + b"x" * 50 + b"\nafter\n" + b"y" * 20
    assert lines(data, max_line_chars=10, window=7) == [(1, "short"), (2, None), (3, "after"), (4, None)]
    assert lines(b"0123456789\n", max_line_chars=10) == [(1, "0123456789")]


def test_over_long_lines_inside_one_window():
    data = b"a\n" + b"x" * 11 + b"\nb\n" + b"y" * 10 + b"\n" + b"z" * 12
    assert lines(data, max_line_chars=10) == [(1, "a"), (2, None), (3, "b"), (4, "y" * 10), (5, None)]


def _reference_lines(data: bytes, max_chars: int):
    """What iter_lines must yield, computed the plain way (the whole input decoded and split at once)."""
    text = data.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    parts = text.split("\n")
    if parts[-1] == "":
        parts.pop()
    return [(number, None if len(part) > max_chars else part) for number, part in enumerate(parts, 1)]


def test_runs_match_a_plain_split_for_every_window_size():
    """Lines handed out in runs (window pieces, 4096-line poll boundaries) equal a whole-input split."""
    rng = random.Random("map-import:runs")
    texts = [b"", b"a", b"bc", b"\xc3\xa9"]
    endings = [b"\n", b"\r\n", b"\r", b""]
    for _ in range(300):
        data = b"".join(rng.choice(texts + [b"x" * rng.randint(5, 30)]) + rng.choice(endings)
                        for _ in range(rng.randint(0, 40)))
        window = rng.randint(1, 64)
        max_chars = rng.randint(1, 20)
        assert lines(data, window=window, max_line_chars=max_chars) == _reference_lines(data, max_chars), (data, window)
    many = b"\n".join(b"%d" % index for index in range(10000))
    assert lines(many, window=1000) == [(index + 1, str(index)) for index in range(10000)]


def test_line_cap_inside_a_run():
    data = b"x\n" * 5000
    assert len(lines(data, max_lines=5000)) == 5000
    read = []
    with pytest.raises(LimitError, match="more than 4100 lines"):
        for pair in iter_lines(data, "utf-8", Limits(max_lines=4100)):
            read.append(pair)
    assert len(read) == 4100 and read[-1] == (4100, "x")


def test_line_cap_raises_limit_error():
    assert len(lines(b"a\nb\nc\n", max_lines=3)) == 3
    with pytest.raises(LimitError, match="more than 2 lines"):
        lines(b"a\nb\nc\n", max_lines=2)
    with pytest.raises(LimitError):
        lines(b"a\nb\nc", max_lines=2)


def test_cancel_is_polled_every_4096_lines():
    asked = []

    def cancel():
        asked.append(1)
        return len(asked) > 1

    data = b"x\n" * 10000
    with pytest.raises(AnalysisCancelled):
        list(iter_lines(data, "utf-8", Limits(), cancel))
    assert len(asked) == 2
    assert len(list(iter_lines(data, "utf-8", Limits(), lambda: False))) == 10000


def test_cancel_is_polled_per_window_inside_long_lines():
    """A file of one huge line (or a few long ones) still asks before every window."""
    asked = []
    data = b"x" * (256 * 1024)  # one 256 KiB line, no newline
    lines_read = list(iter_lines(data, "utf-8", Limits(window=4096), lambda: asked.append(1) or False))
    assert lines_read == [(1, None)] and len(asked) == 64
    with pytest.raises(AnalysisCancelled):
        list(iter_lines(data, "utf-8", Limits(window=4096), lambda: len(asked) > 70 or bool(asked.append(1))))


def test_progress_reports_bytes():
    seen = []
    list(iter_lines(b"abc\n" * 10, "utf-8", Limits(window=8), progress=lambda done, total: seen.append((done, total))))
    assert seen[-1] == (40, 40) and len(seen) == 5 and all(t == 40 for _d, t in seen)


def test_iter_lines_rejects_bad_arguments():
    with pytest.raises(ValueError):
        list(iter_lines(b"x", "no-such-codec"))
    with pytest.raises(TypeError):
        list(iter_lines(memoryview(b"abcd").cast("H"), "utf-8"))


def test_head_lines_are_bounded():
    data = b"".join(b"line %d\n" % i for i in range(100))
    assert head_lines(data, "utf-8", Limits(detect_lines=5)) == [f"line {i}" for i in range(5)]
    assert head_lines(data, "utf-8", Limits(detect_bytes=14)) == ["line 0", "line 1"]


@pytest.mark.parametrize("token, expected", [
    ("1000", 0x1000), ("0x1000", 0x1000), ("0X1f", 0x1F), ("1000h", 0x1000), ("1fH", 0x1F),
    ("ffffffffffffffff", 2 ** 64 - 1), ("0" * 24 + "1", 1), ("0x" + "0" * 30 + "ab", 0xAB),
    ("", None), ("0x", None), ("h", None), ("g1", None), ("1_0", None), ("+10", None), ("-10", None), (" 10", None),
    ("1" * 17, None), ("0x" + "1" * 39, None), ("\u0661\u0662", None), ("0x10h", None),
])
def test_parse_hex(token, expected):
    assert parse_hex(token) == expected


def test_parse_hex_digit_cap():
    assert parse_hex("123456789", max_digits=8) is None and parse_hex("12345678", max_digits=8) == 0x12345678


@pytest.mark.parametrize("token, expected", [
    ("1000", 0x1000), ("0x1000", 0x1000), ("1000h", None), ("ffH", None), ("0x10h", None), ("h", None), ("", None),
])
def test_parse_hex_without_the_h_suffix(token, expected):
    assert parse_hex(token, suffix=False) == expected


@pytest.mark.parametrize("token, expected", [
    ("0", 0), ("123", 123), ("0" * 30 + "7", 7), ("9" * 20, 10 ** 20 - 1), ("9" * 21, None), ("", None),
    ("12a", None), ("-1", None), ("\u0661", None), ("1" * 41, None),
])
def test_parse_dec(token, expected):
    assert parse_dec(token) == expected


def test_parse_int():
    assert parse_int("0x10") == 16 and parse_int("10") == 10 and parse_int("") is None and parse_int("0xg") is None


@pytest.mark.parametrize("text, expected", [
    ("0x1000", 0x1000), ("-0x1000", -0x1000), ("+0x10", 0x10), ("1000h", 0x1000), ("  0x20  ", 0x20),
    ("- 0x10", -0x10), ("ff", 0xFF), ("0", 0),
])
def test_parse_offset(text, expected):
    assert parse_offset(text) == expected


@pytest.mark.parametrize("text", ["", "   ", "-", "0xzz", "12 34", "1" * 50, "0x1g", "--1", "1.5"])
def test_parse_offset_rejects(text):
    with pytest.raises(ParseError, match="not a hexadecimal offset"):
        parse_offset(text)


def test_parse_offset_needs_text():
    with pytest.raises(TypeError):
        parse_offset(b"0x10")
