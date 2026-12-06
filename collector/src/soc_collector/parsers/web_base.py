"""Record and result types for the nginx parsers (ADR-0015).

The three-way split of a line's fate is part of the contract and is kept apart on purpose:

* **Parsed** (:class:`WebParsed`): a well-formed log line. A well-formed line whose *request*
  nginx could not parse as HTTP is still parsed, flagged ``malformed_request``, and carries no
  method, path or query: it is a security-relevant event, not a failure.
* **Malformed** (:class:`~soc_collector.parsers.base.Failed`): the log line itself does not match
  the format, or a mandatory field (time, status, client address) is invalid. A reason code only,
  never any log content.
* **Intentionally ignored** (:class:`~soc_collector.parsers.base.Ignored`): well-formed but not
  handled (blank lines). Policy such as "below ``error_min_level``" is the mapper's job, not the
  parser's, so it stays visible under a named counter.

These types are separate from ``Parsed``/``AuthRecord`` so that the Day 12 authentication path is
untouched until the pipeline is generalized (Stage 2).
"""

from dataclasses import dataclass
from datetime import datetime

from soc_collector.parsers.base import Failed, Ignored, RecordKind

MAX_WEB_LINE_CHARS = 16384  # nginx allows 8 KiB request lines; longer lines are counted failures

ERROR_LEVELS = ("debug", "info", "notice", "warn", "error", "crit", "alert", "emerg")


def level_rank(level: str) -> int:
    """Position of an nginx error level, ``debug`` lowest. Unknown levels rank as ``debug``."""
    return ERROR_LEVELS.index(level) if level in ERROR_LEVELS else 0


@dataclass(frozen=True, slots=True)
class WebAccessRecord:
    timestamp: datetime  # timezone-aware UTC
    remote_ip: str  # canonical; an IPv4-mapped IPv6 address is reported as IPv4
    status: int  # 100-599
    kind: RecordKind = RecordKind.WEB_ACCESS
    method: str | None = None
    path: str | None = None  # as sent (not decoded), at most 512 characters
    query: str | None = None  # secret values redacted, at most 512 characters
    http_version: str | None = None
    bytes_sent: int | None = None
    request_length: int | None = None
    referrer: str | None = None  # a URL without credentials or query secrets
    user_agent: str | None = None
    request_time: float | None = None
    upstream_time: float | None = None  # the last upstream's time when nginx logged a list
    username: str | None = None  # $remote_user: attacker-controlled, bounded, never trusted
    host: str | None = None
    malformed_request: bool = False
    path_truncated: bool = False
    query_truncated: bool = False
    suspicious_syntax: bool = False  # the username imitates log structure
    ipv4_mapped: bool = False  # the logged address was ``::ffff:a.b.c.d``
    method_as_logged: str | None = None  # set only when upper-casing changed the method


@dataclass(frozen=True, slots=True)
class WebErrorRecord:
    timestamp: datetime  # timezone-aware UTC
    level: str  # one of ERROR_LEVELS
    pid: int
    tid: int
    message: str  # credentials redacted, bounded
    kind: RecordKind = RecordKind.WEB_ERROR
    connection_id: int | None = None
    error_kind: str = "other"  # a small fixed vocabulary, see web_error.ERROR_KINDS
    client_ip: str | None = None  # None: nginx logged no client (a local condition)
    server: str | None = None
    method: str | None = None
    path: str | None = None
    query: str | None = None
    http_version: str | None = None
    host: str | None = None
    referrer: str | None = None
    username: str | None = None  # only for the basic-auth error kinds; attacker-controlled
    timestamp_ambiguous: bool = False  # DST-ambiguous local time; the earlier instant was used
    message_truncated: bool = False
    path_truncated: bool = False
    query_truncated: bool = False
    suspicious_syntax: bool = False  # text in the line imitates the client/request trailer
    ipv4_mapped: bool = False


@dataclass(frozen=True, slots=True)
class WebParsed:
    record: WebAccessRecord | WebErrorRecord
    # The line to send as ``raw`` when it differs from the line read: a format with an ignored
    # field (``$http_x_forwarded_for``) has that field's value blanked here, so it cannot leave
    # the host in any form. None means the line itself.
    line: str | None = None


type WebResult = WebParsed | Ignored | Failed
