"""nginx records -> the shape of an event (ADR-0015). Pure: no fingerprints, no host policy.

``EventMapper`` adds what is common to every source (fingerprint, ``raw``, the host address
policy); this module only decides category, action, outcome, severity, description and metadata.
Metadata is flat, bounded and has fixed keys; absent fields are omitted, never invented.
"""

from dataclasses import dataclass
from typing import Any

from soc_collector.config import WebConfig
from soc_collector.parsers.web_base import WebAccessRecord, WebErrorRecord, level_rank

SOURCE_APP_NGINX = "nginx"
ACTION_HTTP_REQUEST = "http_request"  # the only action the backend's web rules count
ACTION_WEB_LOGIN = "web_login"
ACTION_NGINX_ERROR = "nginx_error"
_MAX_DESCRIPTION = 1000  # the backend's limit
_FLAGS_ACCESS = ("malformed_request", "path_truncated", "query_truncated", "suspicious_syntax")
_FLAGS_ERROR = (
    "timestamp_ambiguous",
    "message_truncated",
    "path_truncated",
    "query_truncated",
    "suspicious_syntax",
)
_AUTH_REQUIRED = frozenset({401, 403, 429})


@dataclass(frozen=True, slots=True)
class WebShape:
    category: str
    action: str
    outcome: str
    severity: str
    description: str
    source_ip: str | None  # None: nginx logged no client; the mapper applies the host policy
    metadata: dict[str, Any]


def is_auth_path(path: str | None, patterns: tuple[str, ...]) -> bool:
    """Exact match, or prefix match for a pattern ending in ``*``. The path is matched as sent."""
    if path is None:
        return False
    for pattern in patterns:
        if pattern.endswith("*"):
            if path.startswith(pattern[:-1]):
                return True
        elif path == pattern:
            return True
    return False


def emitted(record: WebAccessRecord, web: WebConfig) -> bool:
    """The emission policy. Requests nginx could not parse always count as errors."""
    return web.emit == "all" or record.status >= 400 or record.malformed_request


def level_emitted(record: WebErrorRecord, web: WebConfig) -> bool:
    return level_rank(record.level) >= level_rank(web.error_min_level)


def _status_shape(status: int) -> tuple[str, str]:
    """(outcome, severity) for a response status."""
    if status in _AUTH_REQUIRED or status >= 500:
        return "failure", "low"
    if status == 499:
        return "unknown", "info"
    if status >= 400:
        return "failure", "info"
    if status >= 200:
        return "success", "info"
    return "unknown", "info"


def _put(meta: dict[str, Any], **fields: Any) -> None:
    meta.update({k: v for k, v in fields.items() if v is not None})


def access_shape(r: WebAccessRecord, web: WebConfig) -> WebShape:
    outcome, severity = _status_shape(r.status)
    login = r.status in web.auth_failure_statuses and is_auth_path(r.path, web.auth_paths)
    meta: dict[str, Any] = {"status_code": r.status}
    _put(
        meta,
        method=r.method,
        method_as_logged=r.method_as_logged,
        path=r.path,
        query=r.query if web.include_query else None,
        http_version=r.http_version,
        bytes=r.bytes_sent,
        request_length=r.request_length,
        user_agent=r.user_agent,
        referrer=r.referrer,
        request_time=r.request_time,
        upstream_time=r.upstream_time,
        username=r.username,
        host=r.host,
    )
    meta.update({flag: True for flag in _FLAGS_ACCESS if getattr(r, flag)})
    if r.ipv4_mapped:
        meta["ipv4_mapped"] = True
    what = f"{r.method} {r.path}" if r.method and r.path else "unparseable request"
    if login:
        return WebShape(
            "authentication",
            ACTION_WEB_LOGIN,
            "failure",
            "low",
            f"Web login failed (HTTP {r.status}) {what}",
            r.remote_ip,
            meta,
        )
    return WebShape(
        "web",
        ACTION_HTTP_REQUEST,
        outcome,
        severity,
        f"HTTP {r.status} {what}"[:_MAX_DESCRIPTION],
        r.remote_ip,
        meta,
    )


def _error_severity(level: str) -> str:
    if level in {"emerg", "alert"}:
        return "high"
    if level == "crit":
        return "medium"
    if level in {"error", "warn"}:
        return "low"
    return "info"


def error_shape(r: WebErrorRecord, web: WebConfig) -> WebShape:
    meta: dict[str, Any] = {"level": r.level, "error_kind": r.error_kind, "message": r.message}
    _put(
        meta,
        pid=r.pid,
        connection_id=r.connection_id,
        server=r.server,
        method=r.method,
        path=r.path,
        query=r.query if web.include_query else None,
        http_version=r.http_version,
        host=r.host,
        referrer=r.referrer,
        username=r.username,
    )
    meta.update({flag: True for flag in _FLAGS_ERROR if getattr(r, flag)})
    if r.ipv4_mapped:
        meta["ipv4_mapped"] = True
    return WebShape(
        "web" if r.client_ip else "system",
        ACTION_NGINX_ERROR,
        "unknown",
        _error_severity(r.level),
        f"nginx {r.level}: {r.message}"[:_MAX_DESCRIPTION],
        r.client_ip,
        meta,
    )
