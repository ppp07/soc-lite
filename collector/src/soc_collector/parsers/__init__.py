"""Log line parsers. See ``line.LineParser`` for the entry point."""

from soc_collector.parsers.base import (
    AuthRecord,
    Failed,
    FailureReason,
    Ignored,
    Parsed,
    ParseResult,
    RecordKind,
    Suppressed,
    SuppressReason,
)
from soc_collector.parsers.line import LineParser, ParserOptions
from soc_collector.parsers.web_access import WebAccessParser
from soc_collector.parsers.web_base import (
    WebAccessRecord,
    WebErrorRecord,
    WebParsed,
    WebResult,
)
from soc_collector.parsers.web_error import WebErrorParser
from soc_collector.parsers.webformat import COMBINED, COMMON, FormatError, LogFormat, resolve_format

__all__ = [
    "COMBINED",
    "COMMON",
    "AuthRecord",
    "Failed",
    "FailureReason",
    "FormatError",
    "Ignored",
    "LineParser",
    "LogFormat",
    "ParseResult",
    "Parsed",
    "ParserOptions",
    "RecordKind",
    "SuppressReason",
    "Suppressed",
    "WebAccessParser",
    "WebAccessRecord",
    "WebErrorParser",
    "WebErrorRecord",
    "WebParsed",
    "WebResult",
    "resolve_format",
]
