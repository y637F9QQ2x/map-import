from __future__ import annotations

import pytest

from map_import.core.errors import AnalysisCancelled, LimitError, MapImportError, ParseError, UnsupportedFormat


def test_hierarchy():
    assert issubclass(ParseError, MapImportError) and issubclass(AnalysisCancelled, MapImportError)
    assert issubclass(LimitError, ParseError) and issubclass(UnsupportedFormat, ParseError)
    assert not issubclass(AnalysisCancelled, ParseError)


def test_parse_error_carries_the_line():
    error = ParseError("bad entry", 12)
    assert error.line == 12 and error.message == "bad entry" and str(error) == "bad entry (line 12)"
    assert str(ParseError("bad")) == "bad" and ParseError("bad").line is None
    assert str(LimitError("too many", 3)) == "too many (line 3)"


def test_unsupported_format_carries_dialect_and_pointer():
    error = UnsupportedFormat("declined", "delphi", "use another tool")
    assert (error.dialect, error.pointer, str(error), error.line) == ("delphi", "use another tool", "declined", None)
    with pytest.raises(ParseError):
        raise error
