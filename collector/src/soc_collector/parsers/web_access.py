"""nginx access log: one line in, one :data:`WebResult` out. Never raises on input.

Order of work is cheap-first: size, blank, template scan, then field by field. Every mandatory
field has its own failure reason (``bad_timestamp``, ``bad_status``, ``non_ip_source``); the line
itself not matching the format is ``malformed_message``. A failure carries a reason code and never
any log content. Optional fields that are present but invalid make the line malformed (a format
mismatch must be loud, not a silently thinner event); fields that are simply absent are None.
"""

from collections.abc import Callable
from datetime import UTC, datetime

from soc_collector.parsers.base import (
    MAX_USERNAME,
    Failed,
    FailureReason,
    Ignored,
    clean,
)
from soc_collector.parsers.timestamps import TimestampError, parse_iso, parse_time_local
from soc_collector.parsers.web_base import (
    MAX_WEB_LINE_CHARS,
    WebAccessRecord,
    WebParsed,
    WebResult,
)
from soc_collector.parsers.webformat import COMBINED, LogFormat, scrub_spans
from soc_collector.parsers.webtarget import (
    MALFORMED_REQUEST,
    MAX_HOST,
    MAX_USER_AGENT,
    RequestInfo,
    client_ip,
    parse_request_line,
    redact_referrer,
    safe_text,
)
from soc_collector.regex import ascii_regex

_STATUS = ascii_regex(r"[0-9]{3}")
_INTEGER = ascii_regex(r"[0-9]{1,18}")
_DECIMAL = ascii_regex(r"[0-9]{1,9}(?:\.[0-9]{1,9})?")
_UPSTREAM_SPLIT = ascii_regex(r" : |, ")
_FORGED_USER = ascii_regex(r"[\[\]\"]")
_SENTINEL = "-"


def _now() -> datetime:
    return datetime.now(UTC)


class _Invalid(Exception):
    """A present optional field is malformed (reason: the line does not match the format)."""


def _optional_int(values: dict[str, str], name: str) -> int | None:
    raw = values.get(name)
    if raw is None or raw == _SENTINEL:
        return None
    if _INTEGER.fullmatch(raw) is None:
        raise _Invalid
    return int(raw)


def _optional_seconds(values: dict[str, str], name: str) -> float | None:
    raw = values.get(name)
    if raw is None or raw == _SENTINEL:
        return None
    if _DECIMAL.fullmatch(raw) is None:
        raise _Invalid
    return float(raw)


def _last_upstream_time(raw: str | None) -> float | None:
    """nginx logs ``0.002, 0.001`` or ``0.002 : 0.001`` when a request visited several upstreams."""
    if raw is None:
        return None
    for part in reversed(_UPSTREAM_SPLIT.split(raw.strip())):
        if _DECIMAL.fullmatch(part):
            return float(part)
    return None


def _request(values: dict[str, str]) -> RequestInfo:
    if "request" in values:
        return parse_request_line(values["request"])
    method, uri = values.get("request_method", ""), values.get("request_uri", "")
    protocol = values.get("server_protocol")
    if not method or not uri:
        return MALFORMED_REQUEST
    return parse_request_line(f"{method} {uri}" + (f" {protocol}" if protocol else ""))


class WebAccessParser:
    """Parses lines of one nginx access-log source in a fixed ``log_format``."""

    def __init__(
        self,
        log_format: LogFormat = COMBINED,
        *,
        max_line_chars: int = MAX_WEB_LINE_CHARS,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        self._format = log_format
        self._max = max_line_chars
        self._clock = clock

    def parse(self, line: str, *, reference: datetime | None = None) -> WebResult:
        """``reference`` is accepted for interface parity with the other parsers and unused:
        every access-log timestamp carries its own offset."""
        _ = reference
        text = line.rstrip("\r\n")
        if not text.strip():
            return Ignored()
        if len(text) > self._max:
            return Failed(FailureReason.LINE_TOO_LONG)
        try:
            return self._parse(text)
        except _Invalid:
            return Failed(FailureReason.MALFORMED_MESSAGE)
        except Exception:
            return Failed(FailureReason.INTERNAL_ERROR)

    def _parse(self, text: str) -> WebResult:
        extracted = self._format.extract_with_spans(text)
        if extracted is None:
            return Failed(FailureReason.MALFORMED_MESSAGE)
        values, ignored = extracted
        address = client_ip(values["remote_addr"])
        if address is None:
            return Failed(FailureReason.NON_IP_SOURCE)
        now = self._clock()
        try:
            if "time_local" in values:
                instant = parse_time_local(values["time_local"], now)
            else:
                instant, _ambiguous = parse_iso(values["time_iso8601"], now)
        except TimestampError as exc:
            return Failed(exc.reason)
        status_text = values["status"]
        if _STATUS.fullmatch(status_text) is None or not 100 <= int(status_text) <= 599:
            return Failed(FailureReason.BAD_STATUS)
        request = _request(values)
        raw_user = values.get("remote_user", _SENTINEL)
        username = None if raw_user == _SENTINEL else (clean(raw_user, MAX_USERNAME) or None)
        suspicious = bool(
            _FORGED_USER.search(raw_user)
            or (raw_user != _SENTINEL and len(raw_user) > MAX_USERNAME)
        )
        agent = values.get("http_user_agent")
        referrer = values.get("http_referer")
        return WebParsed(
            WebAccessRecord(
                timestamp=instant,
                remote_ip=address[0],
                status=int(status_text),
                method=request.method,
                path=request.path,
                query=request.query,
                http_version=request.http_version,
                bytes_sent=_optional_int(values, "body_bytes_sent")
                if "body_bytes_sent" in values
                else _optional_int(values, "bytes_sent"),
                request_length=_optional_int(values, "request_length"),
                referrer=redact_referrer(referrer) if referrer is not None else None,
                user_agent=safe_text(agent, MAX_USER_AGENT) if agent is not None else None,
                request_time=_optional_seconds(values, "request_time"),
                upstream_time=_last_upstream_time(values.get("upstream_response_time")),
                username=username,
                host=safe_text(values["host"], MAX_HOST) if "host" in values else None,
                malformed_request=request.malformed,
                path_truncated=request.path_truncated,
                query_truncated=request.query_truncated,
                suspicious_syntax=suspicious,
                ipv4_mapped=address[1],
                method_as_logged=request.method_as_logged,
            ),
            line=scrub_spans(text, ignored) if ignored else None,
        )
