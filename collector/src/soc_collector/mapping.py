"""Parsed records -> payloads for ``POST /api/v1/ingest/events`` (the existing ``EventIn``).

No backend schema change is needed. The contract is verified against the real ``EventIn`` in
``tests/contract`` (run with the backend's environment; see that directory's docstring).

Classification (ADR-0014):

* A record with a **genuine, validated remote IP** (sshd, or a PAM failure whose ``rhost`` is an
  IP) is ``category=authentication`` with ``source_ip`` = that remote address, so the existing
  ``auth.*`` rules apply unchanged.
* A **local** record (sudo, su, PAM without a remote host) is ``category=process`` and carries
  the *configured* ``host_ip`` as ``source_ip`` (the schema requires one). Authentication rules
  only read ``category=authentication``, so these never reach them. With no ``host_ip`` the
  event is **dropped and reported** (``unpublishable_no_host_ip``): an address is never invented.
"""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from soc_collector.config import Config, WebConfig
from soc_collector.parsers.base import AuthRecord, RecordKind, normalize_ip
from soc_collector.parsers.web_base import WebAccessRecord, WebErrorRecord
from soc_collector.parsers.webtarget import redact_web_raw
from soc_collector.redact import MAX_RAW, redact_raw_line
from soc_collector.regex import ascii_regex
from soc_collector.web_mapping import (
    SOURCE_APP_NGINX,
    WebShape,
    access_shape,
    emitted,
    error_shape,
    level_emitted,
)

SOURCE_APP_SSHD = "sshd"
SOURCE_APP_SUDO = "sudo"
SOURCE_APP_SU = "su"
SOURCE_APP_PAM = "pam"
# The complete set of ``source_app`` values this collector emits: register a source's
# ``allowed_apps`` with exactly these.
SOURCE_APPS = frozenset(
    {SOURCE_APP_SSHD, SOURCE_APP_SUDO, SOURCE_APP_SU, SOURCE_APP_PAM, SOURCE_APP_NGINX}
)

_APPS_BY_SOURCE_KIND = {
    "auth": (SOURCE_APP_SSHD, SOURCE_APP_SUDO, SOURCE_APP_SU, SOURCE_APP_PAM),
    "nginx_access": (SOURCE_APP_NGINX,),
    "nginx_error": (SOURCE_APP_NGINX,),
}


def required_source_apps(config: Config) -> tuple[str, ...]:
    """The ``source_app`` values this configuration can send, sorted. A SOC-Lite source that
    restricts ``allowed_apps`` must list every one, or the server rejects those events."""
    return tuple(sorted({app for s in config.sources for app in _APPS_BY_SOURCE_KIND[s.kind]}))


FINGERPRINT_PREFIX = "lc1"
_HEX32 = ascii_regex(r"[0-9a-f]{32}")
_MAX_DESCRIPTION = 1000  # the backend's limit


class DropReason(StrEnum):
    PREAUTH_CLOSE_DISABLED = "preauth_close_disabled"
    UNPUBLISHABLE_NO_HOST_IP = "unpublishable_no_host_ip"
    BELOW_EMIT_THRESHOLD = "below_emit_threshold"  # nginx access line the emit policy skips
    BELOW_ERROR_LEVEL = "below_error_level"  # nginx error line under web.error_min_level


@dataclass(frozen=True, slots=True)
class LineOrigin:
    """Where a line came from. Supplied by the tailer (Stage 4).

    ``generation_id`` identifies one lifetime of the file's content (a fresh random token each
    time the file is rotated or truncated); ``offset`` is the byte offset of the line start.
    Together they are unique per physical line even when two lines have identical text.
    """

    generation_id: str
    offset: int

    def __post_init__(self) -> None:
        if not _HEX32.fullmatch(self.generation_id):
            msg = "generation_id must be 32 lowercase hex characters"
            raise ValueError(msg)
        if self.offset < 0:
            msg = "offset must not be negative"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class MapperSettings:
    host_id: str
    host_ip: str | None = None
    include_raw: bool = False
    sudo_log_args: bool = False
    emit_preauth_close: bool = False
    web: WebConfig = field(default_factory=WebConfig)

    def __post_init__(self) -> None:
        if not _HEX32.fullmatch(self.host_id):
            msg = "host_id must be 32 lowercase hex characters"
            raise ValueError(msg)
        if self.host_ip is not None and normalize_ip(self.host_ip) != self.host_ip:
            msg = "host_ip must be a canonical IP address or None"
            raise ValueError(msg)

    @classmethod
    def from_config(cls, config: Config, host_id: str) -> "MapperSettings":
        return cls(
            host_id=host_id,
            host_ip=config.host_ip,
            include_raw=config.options.include_raw,
            sudo_log_args=config.options.sudo_log_args,
            emit_preauth_close=config.options.emit_preauth_close,
            web=config.web,
        )


@dataclass(frozen=True, slots=True)
class Mapped:
    event: dict[str, Any]


@dataclass(frozen=True, slots=True)
class Dropped:
    reason: DropReason


type MapResult = Mapped | Dropped


@dataclass(frozen=True, slots=True)
class _Shape:
    category: str
    action: str
    outcome: str
    severity: str
    description: str


def fingerprint(host_id: str, origin: LineOrigin) -> str:
    """``lc1:<host_id>:<generation_id>:<offset>``, at most 90 characters, ``[A-Za-z0-9:]`` only.

    Stable across restarts for the same physical line, unique across file generations, and
    different for repeated identical text. Compatible with the backend's per-key deduplication.
    """
    return f"{FINGERPRINT_PREFIX}:{host_id}:{origin.generation_id}:{origin.offset}"


def _who(name: str | None) -> str:
    return name if name else "unknown user"


def _shape(r: AuthRecord) -> _Shape:
    user = _who(r.username)
    where = f" from {r.remote_ip}" if r.remote_ip else ""
    method = f" ({r.auth_method})" if r.auth_method else ""
    invalid = "invalid user " if r.invalid_user else ""
    auth = "authentication"
    match r.kind:
        case RecordKind.SSH_ACCEPTED:
            return _Shape(
                auth,
                "ssh_login",
                "success",
                "medium" if r.username == "root" else "info",
                f"SSH login succeeded for {user}{where}{method}",
            )
        case RecordKind.SSH_FAILED:
            return _Shape(
                auth,
                "ssh_login",
                "failure",
                "low",
                f"SSH login failed for {invalid}{user}{where}{method}",
            )
        case RecordKind.SSH_INVALID_USER:
            # Precedes the "Failed password" line of the same attempt, so it is not a failure
            # itself: counting both would double the failures that thresholds are tuned on.
            return _Shape(
                auth,
                "ssh_invalid_user",
                "unknown",
                "info",
                f"SSH attempt for invalid user {user}{where}",
            )
        case RecordKind.SSH_MAX_AUTH:
            return _Shape(
                auth,
                "ssh_max_auth_attempts",
                "unknown",
                "low",
                f"SSH maximum authentication attempts exceeded for {invalid}{user}{where}",
            )
        case RecordKind.SSH_PREAUTH_CLOSE:
            return _Shape(
                auth,
                "ssh_connection_closed",
                "unknown",
                "info",
                f"SSH connection closed before authentication for {invalid}{user}{where}",
            )
        case RecordKind.PAM_AUTH_FAILURE:
            service = r.pam_service or "unknown"
            if r.remote_ip:
                return _Shape(
                    auth,
                    "pam_auth_failure",
                    "failure",
                    "low",
                    f"PAM authentication failure for {user} in service {service}{where}",
                )
            return _Shape(
                "process",
                "pam_auth_failure",
                "failure",
                "low",
                f"PAM authentication failure for {user} in service {service} (local)",
            )
        case RecordKind.SUDO_COMMAND:
            target = _who(r.target_user)
            return _Shape(
                "process",
                "sudo_command",
                "success",
                "info",
                f"sudo: {user} ran {r.command or '?'} as {target}",
            )
        case RecordKind.SUDO_FAILURE:
            reason = (r.failure_reason or "failure").replace("_", " ")
            tries = f", {r.attempts} attempt(s)" if r.attempts else ""
            serious = r.failure_reason in {"not_in_sudoers", "command_not_allowed"}
            running = f"running {r.command or '?'} as {_who(r.target_user)}"
            return _Shape(
                "process",
                "sudo_failure",
                "failure",
                "medium" if serious else "low",
                f"sudo: {user} failed ({reason}{tries}) {running}",
            )
        case RecordKind.SU_SUCCESS:
            to_root = r.target_user == "root"
            return _Shape(
                "process",
                "su",
                "success",
                "low" if to_root else "info",
                f"su: {user} switched to {_who(r.target_user)}",
            )
        case RecordKind.SU_FAILURE:
            to_root = r.target_user == "root"
            return _Shape(
                "process",
                "su",
                "failure",
                "medium" if to_root else "low",
                f"su: {user} failed to switch to {_who(r.target_user)}",
            )
    msg = f"unhandled record kind {r.kind}"  # pragma: no cover - exhaustive over RecordKind
    raise AssertionError(msg)  # pragma: no cover


_APP_BY_KIND = {
    RecordKind.SSH_ACCEPTED: SOURCE_APP_SSHD,
    RecordKind.SSH_FAILED: SOURCE_APP_SSHD,
    RecordKind.SSH_INVALID_USER: SOURCE_APP_SSHD,
    RecordKind.SSH_MAX_AUTH: SOURCE_APP_SSHD,
    RecordKind.SSH_PREAUTH_CLOSE: SOURCE_APP_SSHD,
    RecordKind.PAM_AUTH_FAILURE: SOURCE_APP_PAM,
    RecordKind.SUDO_COMMAND: SOURCE_APP_SUDO,
    RecordKind.SUDO_FAILURE: SOURCE_APP_SUDO,
    RecordKind.SU_SUCCESS: SOURCE_APP_SU,
    RecordKind.SU_FAILURE: SOURCE_APP_SU,
}
_SUDO_KINDS = frozenset({RecordKind.SUDO_COMMAND, RecordKind.SUDO_FAILURE})


class EventMapper:
    def __init__(self, settings: MapperSettings) -> None:
        self._s = settings

    @property
    def settings(self) -> MapperSettings:
        return self._s

    def map(
        self,
        record: AuthRecord | WebAccessRecord | WebErrorRecord,
        *,
        line: str,
        origin: LineOrigin,
    ) -> MapResult:
        """One parsed line -> one event payload, or the reason it is not published."""
        if isinstance(record, WebAccessRecord | WebErrorRecord):
            return self._map_web(record, line=line, origin=origin)
        return self._map_auth(record, line=line, origin=origin)

    def _map_web(
        self, record: WebAccessRecord | WebErrorRecord, *, line: str, origin: LineOrigin
    ) -> MapResult:
        web = self._s.web
        shape: WebShape
        if isinstance(record, WebAccessRecord):
            if not emitted(record, web):
                return Dropped(DropReason.BELOW_EMIT_THRESHOLD)
            shape = access_shape(record, web)
        else:
            if not level_emitted(record, web):
                return Dropped(DropReason.BELOW_ERROR_LEVEL)
            shape = error_shape(record, web)
        local = shape.source_ip is None
        source_ip = shape.source_ip
        if source_ip is None:  # no client in the line: this host, or nothing, never an invented IP
            if self._s.host_ip is None:
                return Dropped(DropReason.UNPUBLISHABLE_NO_HOST_IP)
            source_ip = self._s.host_ip
            shape.metadata["source_ip_is_host"] = True
        event: dict[str, Any] = {
            "timestamp": record.timestamp.isoformat(),
            "category": shape.category,
            "action": shape.action,
            "outcome": shape.outcome,
            "severity": shape.severity,
            "description": shape.description[:_MAX_DESCRIPTION],
            "source_ip": source_ip,
            "source_app": SOURCE_APP_NGINX,
            "metadata": shape.metadata,
            "fingerprint": fingerprint(self._s.host_id, origin),
        }
        if not local and self._s.host_ip is not None:
            event["destination_ip"] = self._s.host_ip
        if self._s.include_raw:
            raw = redact_web_raw(line)
            if raw:
                event["raw"] = raw
        return Mapped(event)

    def _map_auth(self, record: AuthRecord, *, line: str, origin: LineOrigin) -> MapResult:
        if record.kind is RecordKind.SSH_PREAUTH_CLOSE and not self._s.emit_preauth_close:
            return Dropped(DropReason.PREAUTH_CLOSE_DISABLED)
        shape = _shape(record)
        local = record.remote_ip is None
        if local:
            if self._s.host_ip is None:
                return Dropped(DropReason.UNPUBLISHABLE_NO_HOST_IP)
            source_ip = self._s.host_ip
        else:
            assert record.remote_ip is not None  # noqa: S101 - narrowing for mypy
            source_ip = record.remote_ip

        event: dict[str, Any] = {
            "timestamp": record.timestamp.isoformat(),
            "category": shape.category,
            "action": shape.action,
            "outcome": shape.outcome,
            "severity": shape.severity,
            "description": shape.description[:_MAX_DESCRIPTION],
            "source_ip": source_ip,
            "source_app": _APP_BY_KIND[record.kind],
            "metadata": self._metadata(record, local=local),
            "fingerprint": fingerprint(self._s.host_id, origin),
        }
        if not local and self._s.host_ip is not None:
            event["destination_ip"] = self._s.host_ip
        if self._s.include_raw:
            raw = redact_raw_line(
                line, sudo_command=record.kind in _SUDO_KINDS, keep_args=self._s.sudo_log_args
            )[:MAX_RAW]
            if raw:
                event["raw"] = raw
        return Mapped(event)

    def _metadata(self, r: AuthRecord, *, local: bool) -> dict[str, Any]:
        """Flat, bounded, fixed keys. ``username`` is the key the detection rules read."""
        meta: dict[str, Any] = {"host": r.hostname, "program": r.program}
        optional: dict[str, Any] = {
            "username": r.username,
            "pid": r.pid,
            "port": r.port,
            "auth_method": r.auth_method,
            "target_user": r.target_user,
            "tty": r.tty,
            "command": r.command,
            "failure_reason": r.failure_reason,
            "attempts": r.attempts,
            "pam_service": r.pam_service,
        }
        meta.update({k: v for k, v in optional.items() if v is not None})
        if r.invalid_user:
            meta["invalid_user"] = True
        if r.suspicious_syntax:
            meta["suspicious_syntax"] = True
        if r.timestamp_ambiguous:
            meta["timestamp_ambiguous"] = True
        if local:
            meta["source_ip_is_host"] = True  # source_ip is this host, not a remote peer
        return meta


_FINGERPRINT_SHAPE = ascii_regex(r"[A-Za-z0-9._:-]{1,128}")


def is_valid_fingerprint(value: str) -> bool:
    """The backend's fingerprint pattern, for callers that want to assert it."""
    return _FINGERPRINT_SHAPE.fullmatch(value) is not None
