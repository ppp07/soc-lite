"""Builders for the long-horizon rule tests (simulated events only)."""

from collections.abc import Sequence
from datetime import timedelta
from typing import Any

from app.modules.detection.normalization import NormalizedEvent
from tests.unit.detection.helpers import T0, ev

HOUR = 3600
DAY = 24 * HOUR
NOW = T0 + timedelta(seconds=DAY)  # the horizon is [T0, NOW]


def spaced(
    n: int, *, ip: str, span: float = DAY - 600, start: float = 60, user: str | None = "u",
    outcome: str = "failure", **kw: Any,
) -> list[NormalizedEvent]:  # fmt: skip
    """``n`` events evenly spread over ``span`` seconds."""
    step = span / max(n, 1)
    return [ev(start + i * step, ip=ip, user=user, outcome=outcome, **kw) for i in range(n)]


def spray(
    accounts: int, per_account: int = 2, *, ip: str = "203.0.113.50", span: float = 8 * HOUR
) -> list[NormalizedEvent]:
    out: list[NormalizedEvent] = []
    total = accounts * per_account
    step = span / total
    for i in range(total):
        out.append(ev(60 + i * step, ip=ip, user=f"acct{i % accounts}", outcome="failure"))
    return out


def distributed(
    ips: int, per_ip: int = 3, *, user: str = "victim", span: float = 12 * HOUR
) -> list[NormalizedEvent]:
    out: list[NormalizedEvent] = []
    total = ips * per_ip
    step = span / total
    for i in range(total):
        out.append(ev(60 + i * step, ip=f"198.51.100.{i % ips + 1}", user=user, outcome="failure"))
    return out


def background_successes(
    n: int, *, ip: str | None = None, user: str | None = None
) -> Sequence[NormalizedEvent]:
    """Successful logins spread across the whole horizon (a busy gateway / shared account)."""
    step = (DAY - 600) / n
    return [
        ev(30 + i * step, ip=ip or f"192.0.2.{i % 200 + 1}", user=user or f"real{i % 50}",
           outcome="success")
        for i in range(n)
    ]  # fmt: skip
