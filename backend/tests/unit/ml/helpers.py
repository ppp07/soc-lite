"""Builders shared by the ML unit tests: normalized events and a fitted model."""

from datetime import UTC, datetime, timedelta

from app.modules.detection.normalization import IpScope, NormalizedEvent
from app.modules.events.schemas import Category, Outcome, Severity

WINDOW = timedelta(minutes=15)
T0 = datetime(2026, 3, 2, 10, 0, tzinfo=UTC)  # aligned to 15 minutes
NOW = T0 + timedelta(hours=2)


def event(
    n: int,
    *,
    ip: str = "10.0.0.1",
    at: datetime = T0,
    outcome: Outcome = Outcome.SUCCESS,
    username: str | None = "alice",
    destination: str | None = "10.9.0.1",
    app: str = "idp",
    action: str = "login",
    severity: Severity = Severity.INFO,
    denied: bool = False,
) -> NormalizedEvent:
    failed = outcome is Outcome.FAILURE
    return NormalizedEvent(
        id=f"e{n:06d}",
        timestamp=at + timedelta(seconds=n % 600),
        category=Category.AUTHENTICATION,
        action=action,
        outcome=outcome,
        severity=severity,
        source_ip=ip,
        source_scope=IpScope.PRIVATE,
        destination_ip=destination,
        source_app=app,
        username=username,
        http_status=None,
        is_failed_auth=failed,
        is_successful_auth=outcome is Outcome.SUCCESS,
        is_denied=denied,
    )
