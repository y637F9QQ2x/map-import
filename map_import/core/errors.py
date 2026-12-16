"""Exception types raised by the core.

Malformed or hostile input only ever surfaces as one of these (or as
``TypeError``/``ValueError`` for a programming error in the caller), never as
``IndexError``, ``UnicodeError``, ``RecursionError`` or ``MemoryError``.
"""

from __future__ import annotations

from typing import Optional

__all__ = ["AnalysisCancelled", "LimitError", "MapImportError", "ParseError", "UnsupportedFormat"]


class MapImportError(Exception):
    """Base class of every error the core raises for bad input or a cancelled run."""


class ParseError(MapImportError):
    """Malformed, truncated or unrecognized input.

    ``line`` is the 1-based line number the problem was detected on, when
    there is one.
    """

    def __init__(self, message: str, line: Optional[int] = None) -> None:
        self.message = message
        self.line = line
        super().__init__(message if line is None else f"{message} (line {line})")


class LimitError(ParseError):
    """A hard cap on a size, a line count or a symbol count was exceeded."""


class UnsupportedFormat(ParseError):
    """A recognized format that this importer declines on purpose.

    ``dialect`` names the format and ``pointer`` says where to turn instead
    (another tool that reads it).
    """

    def __init__(self, message: str, dialect: str, pointer: str) -> None:
        self.dialect = dialect
        self.pointer = pointer
        super().__init__(message)


class AnalysisCancelled(MapImportError):
    """Raised by long-running work when the caller asked it to stop."""
