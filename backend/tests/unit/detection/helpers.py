"""Builders for simulated events (no real data) used by detection tests."""

from datetime import UTC, datetime, timedelta
from typing import Any

from bson import ObjectId

from app.modules.detection.normalization import NormalizedEvent, normalize_event

T0 = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
ATTACKER = "203.0.113.9"


def doc(
    at: datetime | float = 0,
    *,
    category: str = "authentication",
    action: str = "login",
    outcome: str = "failure",
    severity: str = "low",
    ip: str = ATTACKER,
    app: str = "sshd",
    user: str | None = None,
    status: int | None = None,
    meta: dict[str, Any] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """A stored-event document. ``at`` is seconds after T0 (or an absolute datetime)."""
    metadata: dict[str, Any] = {}
    if user is not None:
        metadata["username"] = user
    if status is not None:
        metadata["status_code"] = status
    metadata.update(meta or {})
    return {
        "_id": ObjectId(),
        "timestamp": at if isinstance(at, datetime) else T0 + timedelta(seconds=at),
        "category": category,
        "action": action,
        "outcome": outcome,
        "severity": severity,
        "source_ip": ip,
        "destination_ip": None,
        "source_app": app,
        "metadata": metadata,
        **extra,
    }


def ev(*args: Any, **kwargs: Any) -> NormalizedEvent:
    event = normalize_event(doc(*args, **kwargs))
    assert event is not None
    return event


def evs(items: list[NormalizedEvent]) -> list[NormalizedEvent]:
    return sorted(items, key=lambda e: (e.timestamp, e.id))


def fails(n: int, *, start: float = 0, step: float = 1, **kw: Any) -> list[NormalizedEvent]:
    kw.setdefault("outcome", "failure")
    return [ev(start + i * step, **kw) for i in range(n)]
