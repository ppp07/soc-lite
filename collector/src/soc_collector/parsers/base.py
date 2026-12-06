"""Result types shared by the parsers.

A parser never raises on input and never puts log content into a failure: a failure is a
:class:`FailureReason` code, so counters and logs cannot leak what an attacker wrote into a log.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from ipaddress import ip_address

from soc_collector.regex import ascii_regex

MAX_LINE_CHARS = 8192  # longer lines are rejected whole (they also exceed the backend's raw cap)
MAX_USERNAME = 64  # the backend truncates account names to 64 characters too
MAX_FIELD = 256


class RecordKind(StrEnum):
    SSH_ACCEPTED = "ssh_accepted"
    SSH_FAILED = "ssh_failed"
    SSH_INVALID_USER = "ssh_invalid_user"  # precedes "Failed password"; not itself a failure
    SSH_PREAUTH_CLOSE = "ssh_preauth_close"
    SSH_MAX_AUTH = "ssh_max_auth"
    PAM_AUTH_FAILURE = "pam_auth_failure"  # services not covered by a more specific line
    SUDO_COMMAND = "sudo_command"
    SUDO_FAILURE = "sudo_failure"
    SU_SUCCESS = "su_success"
    SU_FAILURE = "su_failure"
    WEB_ACCESS = "web_access"  # one nginx access-log line
    WEB_ERROR = "web_error"  # one nginx error-log line


class FailureReason(StrEnum):
    LINE_TOO_LONG = "line_too_long"
    NOT_SYSLOG = "not_syslog"  # no recognizable syslog header
    BAD_TIMESTAMP = "bad_timestamp"
    TIMESTAMP_IN_FUTURE = "timestamp_in_future"
    YEAR_UNRESOLVABLE = "year_unresolvable"  # legacy timestamp cannot be given a safe year
    NONEXISTENT_LOCAL_TIME = "nonexistent_local_time"  # inside a DST spring-forward gap
    MALFORMED_MESSAGE = "malformed_message"  # a relevant line whose fields do not parse
    NON_IP_SOURCE = "non_ip_source"  # the remote host is not an IP address
    BAD_STATUS = "bad_status"  # an HTTP status that is not three digits in 100-599
    INTERNAL_ERROR = "internal_error"  # a parser bug; isolated, never fatal


class SuppressReason(StrEnum):
    PAM_SSHD_DUPLICATE = "pam_sshd_duplicate"  # covered by sshd's own "Failed ..." line
    PAM_SUDO_DUPLICATE = "pam_sudo_duplicate"  # covered by sudo's failure summary line
    PAM_SU_DUPLICATE = "pam_su_duplicate"  # covered by su's "FAILED SU" line


@dataclass(frozen=True, slots=True)
class Body:
    """What a message parser extracted, before the syslog header is attached."""

    kind: RecordKind
    username: str | None = None
    remote_ip: str | None = None  # a real remote address, or None for local events
    port: int | None = None
    auth_method: str | None = None
    invalid_user: bool = False
    target_user: str | None = None
    tty: str | None = None
    command: str | None = None  # executable only, unless sudo_log_args (then redacted)
    failure_reason: str | None = None
    attempts: int | None = None
    pam_service: str | None = None
    suspicious_syntax: bool = False  # the message embeds text that imitates log structure


@dataclass(frozen=True, slots=True)
class AuthRecord:
    kind: RecordKind
    timestamp: datetime  # timezone-aware UTC
    hostname: str
    program: str
    pid: int | None
    timestamp_ambiguous: bool = False  # DST-ambiguous local time; the earlier instant was used
    username: str | None = None
    remote_ip: str | None = None
    port: int | None = None
    auth_method: str | None = None
    invalid_user: bool = False
    target_user: str | None = None
    tty: str | None = None
    command: str | None = None
    failure_reason: str | None = None
    attempts: int | None = None
    pam_service: str | None = None
    suspicious_syntax: bool = False


@dataclass(frozen=True, slots=True)
class Parsed:
    record: AuthRecord


@dataclass(frozen=True, slots=True)
class Suppressed:
    reason: SuppressReason


@dataclass(frozen=True, slots=True)
class Ignored:
    """A line that is well formed but not an authentication event we handle."""


@dataclass(frozen=True, slots=True)
class Failed:
    reason: FailureReason


type ParseResult = Parsed | Suppressed | Ignored | Failed
type BodyResult = Body | Suppressed | Ignored | Failed


def clean(value: str, limit: int = MAX_FIELD) -> str:
    """Replace non-printable characters (ESC, NUL, ...) and bound the length."""
    return "".join(ch if ch.isprintable() else "?" for ch in value[:limit]).strip()


_IP_CHARS = ascii_regex(r"[0-9A-Fa-f:.]{2,45}(?:%[A-Za-z0-9_.-]{1,16})?")


def normalize_ip(value: str) -> str | None:
    """Canonical IP text, or None when ``value`` is not an IP literal (e.g. a hostname)."""
    if not _IP_CHARS.fullmatch(value):
        return None
    try:
        return str(ip_address(value.split("%", 1)[0]))
    except ValueError:
        return None


def normalize_port(value: str) -> int | None:
    number = int(value)  # callers pass \d{1,5}
    return number if 0 <= number <= 65535 else None
