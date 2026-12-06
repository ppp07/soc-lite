"""What the pipeline needs from a parser, so authentication and web parsers share one loop."""

from datetime import datetime
from typing import Protocol

from soc_collector.parsers.base import ParseResult
from soc_collector.parsers.web_base import WebResult


class LineParserProtocol(Protocol):
    """One line in, one result out; never raises on any input."""

    def parse(self, line: str, *, reference: datetime | None = None) -> ParseResult | WebResult: ...
