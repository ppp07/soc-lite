"""Event normalization and enrichment for detection.

Input is a stored event document (already validated at ingestion, but re-checked here: the
database is a trust boundary too, e.g. documents written by older versions or by hand). Output
is an immutable in-memory view. Nothing is written back, so the original event is preserved
exactly as stored; alerts reference events by id.

Enrichment is limited to facts derivable from the event itself and the standard library:
IP address scope (private/loopback/...), an optional account name and HTTP status read from
``metadata``, and flags classifying authentication and denial outcomes. There is no GeoIP,
reputation or other external intelligence.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from ipaddress import ip_address, ip_network
from typing import Any

from app.modules.events.schemas import Category, Outcome, Severity, strip_control_chars

# Documented metadata conventions (the schema has no first-class user/status fields).
META_USERNAME = "username"
META_STATUS_CODE = "status_code"
MAX_USERNAME = 64


class IpScope(StrEnum):
    LOOPBACK = "loopback"
    PRIVATE = "private"
    LINK_LOCAL = "link_local"
    MULTICAST = "multicast"
    GLOBAL = "global"
    OTHER = "other"  # reserved, unspecified, CGNAT, documentation ranges, ...


_PRIVATE_NETWORKS = tuple(
    ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def classify_ip(value: str) -> IpScope | None:
    """Scope of an IP literal, or None when it is not a valid address."""
    try:
        ip = ip_address(value)
    except ValueError:
        return None
    if ip.is_loopback:
        return IpScope.LOOPBACK
    if ip.is_multicast:
        return IpScope.MULTICAST
    if ip.is_link_local:
        return IpScope.LINK_LOCAL
    if ip.is_global:
        return IpScope.GLOBAL
    if any(ip.version == net.version and ip in net for net in _PRIVATE_NETWORKS):
        return IpScope.PRIVATE
    return IpScope.OTHER


@dataclass(frozen=True, slots=True)
class Vocabulary:
    """Action-name markers (substring match on the lower-case ``action``). Configurable because
    ``action`` is free-form; defaults cover common collector naming."""

    logout_markers: tuple[str, ...] = ("logout", "logoff", "signout", "sign-out", "log-out")
    denied_markers: tuple[str, ...] = (
        "denied",
        "deny",
        "forbidden",
        "unauthorized",
        "unauthorised",
    )
    denied_http_statuses: frozenset[int] = field(default=frozenset({401, 403}))


DEFAULT_VOCABULARY = Vocabulary()


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    id: str
    timestamp: datetime  # timezone-aware UTC
    category: Category
    action: str
    outcome: Outcome
    severity: Severity
    source_ip: str
    source_scope: IpScope
    destination_ip: str | None
    source_app: str
    username: str | None
    http_status: int | None
    is_failed_auth: bool  # authentication category, outcome failure
    is_successful_auth: bool  # authentication category, outcome success, not a logout
    is_denied: bool  # non-authentication access denial (401/403 or a denial action)


def _aware_utc(value: object) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)  # the driver is configured tz_aware; be lenient anyway
    return value.astimezone(UTC)


def _enum[E: StrEnum](kind: type[E], value: object) -> E | None:
    if not isinstance(value, str):
        return None
    try:
        return kind(value)
    except ValueError:
        return None


def _username(metadata: object) -> str | None:
    if not isinstance(metadata, dict):
        return None
    value = metadata.get(META_USERNAME)
    if not isinstance(value, str):
        return None
    cleaned = strip_control_chars(value).lower()[:MAX_USERNAME].strip()
    return cleaned or None


def _http_status(metadata: object) -> int | None:
    if not isinstance(metadata, dict):
        return None
    value = metadata.get(META_STATUS_CODE)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 100 <= value <= 599 else None


def normalize_event(
    doc: dict[str, Any], vocabulary: Vocabulary = DEFAULT_VOCABULARY
) -> NormalizedEvent | None:
    """Normalize one stored event. Returns None (never raises) for malformed documents."""
    try:
        timestamp = _aware_utc(doc.get("timestamp"))
        category = _enum(Category, doc.get("category"))
        outcome = _enum(Outcome, doc.get("outcome", Outcome.UNKNOWN.value))
        severity = _enum(Severity, doc.get("severity"))
        action = doc.get("action")
        source_ip = doc.get("source_ip")
        source_app = doc.get("source_app")
        event_id = doc.get("_id")
        if (
            timestamp is None
            or category is None
            or outcome is None
            or severity is None
            or not isinstance(action, str)
            or not action
            or not isinstance(source_ip, str)
            or not isinstance(source_app, str)
            or event_id is None
        ):
            return None
        scope = classify_ip(source_ip)
        if scope is None:
            return None
        destination = doc.get("destination_ip")
        if not isinstance(destination, str) or classify_ip(destination) is None:
            destination = None
        metadata = doc.get("metadata")
        status = _http_status(metadata)
        action = action.lower()
        is_auth = category is Category.AUTHENTICATION
        is_logout = any(marker in action for marker in vocabulary.logout_markers)
        denial_signal = status in vocabulary.denied_http_statuses or any(
            marker in action for marker in vocabulary.denied_markers
        )
        return NormalizedEvent(
            id=str(event_id),
            timestamp=timestamp,
            category=category,
            action=action,
            outcome=outcome,
            severity=severity,
            source_ip=str(ip_address(source_ip)),
            source_scope=scope,
            destination_ip=destination,
            source_app=source_app,
            username=_username(metadata),
            http_status=status,
            is_failed_auth=is_auth and outcome is Outcome.FAILURE,
            is_successful_auth=is_auth and outcome is Outcome.SUCCESS and not is_logout,
            is_denied=not is_auth and outcome is not Outcome.SUCCESS and denial_signal,
        )
    except (TypeError, ValueError, OverflowError):
        return None


def normalize_events(
    docs: list[dict[str, Any]], vocabulary: Vocabulary = DEFAULT_VOCABULARY
) -> tuple[list[NormalizedEvent], int]:
    """Normalize a batch, sorted by (timestamp, id). Returns (events, skipped_malformed)."""
    events = [e for d in docs if (e := normalize_event(d, vocabulary)) is not None]
    events.sort(key=lambda e: (e.timestamp, e.id))
    return events, len(docs) - len(events)
