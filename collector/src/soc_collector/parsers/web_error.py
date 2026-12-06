"""nginx error log: ``2026/12/05 10:00:00 [error] 12#12: *7 message, client: IP, server: S, ...``.

The header is a fixed grammar and is trusted only as far as it is validated. The message is
free text and so is the client's request, which nginx echoes into the trailer. An attacker who
controls a path or a Basic user name can therefore put ``, client: 203.0.113.9, server: x`` into
the *message* part of a line. The trailer is accepted only when, from some ``, client: `` marker
on, the whole remainder is an ordered ``client, server, request, subrequest, upstream, host,
referrer`` sequence with a valid IP first. The earliest marker that validates wins (the real
trailer is always the longest valid suffix, so a forged marker earlier in the text cannot hide
it); if markers exist but none validates, no client is attributed and the line is flagged
``suspicious_syntax``. At most 16 markers are tried, so the cost is linear.
"""

from collections.abc import Callable
from datetime import UTC, datetime, tzinfo

from soc_collector.parsers.base import (
    MAX_USERNAME,
    Failed,
    FailureReason,
    Ignored,
    clean,
)
from soc_collector.parsers.timestamps import TimestampError, parse_local
from soc_collector.parsers.web_base import (
    ERROR_LEVELS,
    MAX_WEB_LINE_CHARS,
    WebErrorRecord,
    WebParsed,
    WebResult,
)
from soc_collector.parsers.webtarget import (
    MAX_HOST,
    client_ip,
    parse_request_line,
    redact_message,
    redact_referrer,
    safe_text,
)
from soc_collector.regex import ascii_regex

MAX_MESSAGE = 512
MAX_MARKERS = 16
ERROR_KINDS = (
    "file_not_found",
    "access_forbidden",
    "rate_limited",
    "upstream_timeout",
    "upstream_error",
    "auth_user_unknown",
    "auth_password_mismatch",
    "body_too_large",
    "tls_handshake_failed",
    "other",
)

_HEADER = ascii_regex(
    r"([0-9]{4})/([0-9]{2})/([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) "
    r"\[([a-z]{4,6})\] ([0-9]{1,10})#([0-9]{1,10}): (?:\*([0-9]{1,20}) )?(.*)",
)
_BASIC_USER = ascii_regex(
    r'user "(.{0,200}?)"(?: was not found in |: password mismatch)',
)
_MARKER = ", client: "
_KEYS = ("client", "server", "request", "subrequest", "upstream", "host", "referrer")
_QUOTED = frozenset({"request", "subrequest", "upstream", "host", "referrer"})
_CLASSIFIERS: tuple[tuple[str, str], ...] = (
    ("access forbidden by rule", "access_forbidden"),
    ("is forbidden", "access_forbidden"),
    ("(13: Permission denied)", "access_forbidden"),
    ("(2: No such file or directory)", "file_not_found"),
    ("limiting requests", "rate_limited"),
    ("limiting connections", "rate_limited"),
    ("upstream timed out", "upstream_timeout"),
    ("while connecting to upstream", "upstream_error"),  # observed: connect() failed (111: ...)
    ("upstream prematurely closed", "upstream_error"),
    ("no live upstreams", "upstream_error"),
    ("client intended to send too large body", "body_too_large"),
    ("SSL_do_handshake() failed", "tls_handshake_failed"),
)


def _now() -> datetime:
    return datetime.now(UTC)


def _next_key_at(rest: str, pos: int, later: tuple[str, ...]) -> int:
    """Index of the earliest ``, <later key>: `` at or after ``pos``, else the end of ``rest``."""
    ends = [rest.find(f", {key}: ", pos) for key in later]
    found = [end for end in ends if end >= 0]
    return min(found) if found else len(rest)


def _parse_trailer(rest: str) -> dict[str, str] | None:
    """``client: A, server: B, request: "C"`` as an ordered mapping, or None if it is not one."""
    fields: dict[str, str] = {}
    pos, index = 0, 0
    while True:
        key = next((k for k in _KEYS[index:] if rest.startswith(f"{k}: ", pos)), None)
        if key is None:
            return None
        index = _KEYS.index(key) + 1
        pos += len(key) + 2
        later = _KEYS[index:]
        end = _next_key_at(rest, pos, later)
        value = rest[pos:end]
        if key in _QUOTED:
            if len(value) < 2 or value[0] != '"' or value[-1] != '"':
                return None
            value = value[1:-1]
        elif not value or " " in value:
            return None
        fields[key] = value
        pos = end
        if pos >= len(rest):
            break
        pos += 2  # the ", " that precedes the next key
    return fields if "client" in fields else None


def _split_trailer(text: str) -> tuple[str, dict[str, str] | None, bool]:
    """``(message, trailer, forged)``: the text before a validated trailer, or all of it."""
    start, tried = 0, 0
    while tried < MAX_MARKERS:
        at = text.find(_MARKER, start)
        if at < 0:
            return text, None, tried > 0
        tried += 1
        fields = _parse_trailer(text[at + 2 :])
        if fields is not None and client_ip(fields["client"]) is not None:
            return text[:at], fields, False
        start = at + 1
    return text, None, True


def classify(message: str) -> str:
    """A fixed-vocabulary label for an nginx message; ``other`` when nothing matches."""
    if message.startswith('user "'):
        if '" was not found in "' in message:
            return "auth_user_unknown"
        if '": password mismatch' in message:
            return "auth_password_mismatch"
    for needle, label in _CLASSIFIERS:
        if needle in message:
            return label
    return "other"


class WebErrorParser:
    """Parses lines of one nginx error-log source; local times are read in ``timezone``."""

    def __init__(
        self,
        timezone: tzinfo,
        *,
        max_line_chars: int = MAX_WEB_LINE_CHARS,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        self._tz = timezone
        self._max = max_line_chars
        self._clock = clock

    def parse(self, line: str, *, reference: datetime | None = None) -> WebResult:
        """``reference`` is accepted for interface parity and unused (the year is in the line)."""
        _ = reference
        text = line.rstrip("\r\n")
        if not text.strip():
            return Ignored()
        if len(text) > self._max:
            return Failed(FailureReason.LINE_TOO_LONG)
        try:
            return self._parse(text)
        except Exception:
            return Failed(FailureReason.INTERNAL_ERROR)

    def _parse(self, text: str) -> WebResult:
        header = _HEADER.match(text)
        if header is None or header.group(7) not in ERROR_LEVELS:
            return Failed(FailureReason.MALFORMED_MESSAGE)
        year, month, day, hour, minute, second = (int(header.group(i)) for i in range(1, 7))
        try:
            naive = datetime(year, month, day, hour, minute, second)
            instant, ambiguous = parse_local(naive, self._tz, self._clock())
        except ValueError:
            return Failed(FailureReason.BAD_TIMESTAMP)
        except TimestampError as exc:
            return Failed(exc.reason)
        body = header.group(11)
        message_text, trailer, forged = _split_trailer(body)
        kind = classify(message_text)
        message, truncated = redact_message(message_text, MAX_MESSAGE)
        address = client_ip(trailer["client"]) if trailer else None
        request = (
            parse_request_line(trailer["request"]) if trailer and "request" in trailer else None
        )
        username = None
        if kind.startswith("auth_"):
            matched = _BASIC_USER.match(message_text)
            username = clean(matched.group(1), MAX_USERNAME) or None if matched else None
        host = trailer.get("host") if trailer else None
        referrer = trailer.get("referrer") if trailer else None
        server = trailer.get("server") if trailer else None
        return WebParsed(
            WebErrorRecord(
                timestamp=instant,
                level=header.group(7),
                pid=int(header.group(8)),
                tid=int(header.group(9)),
                message=message,
                connection_id=int(header.group(10)) if header.group(10) else None,
                error_kind=kind,
                client_ip=address[0] if address else None,
                server=safe_text(server, MAX_HOST) if server is not None else None,
                method=request.method if request else None,
                path=request.path if request else None,
                query=request.query if request else None,
                http_version=request.http_version if request else None,
                host=safe_text(host, MAX_HOST) if host is not None else None,
                referrer=redact_referrer(referrer) if referrer is not None else None,
                username=username,
                timestamp_ambiguous=ambiguous,
                message_truncated=truncated,
                path_truncated=request.path_truncated if request else False,
                query_truncated=request.query_truncated if request else False,
                suspicious_syntax=forged,
                ipv4_mapped=address[1] if address else False,
            )
        )
