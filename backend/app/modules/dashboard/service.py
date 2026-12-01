from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from app.modules.dashboard.repository import DashboardRepository
from app.modules.dashboard.schemas import (
    AlertsPoint,
    AlertsSeries,
    DashboardSummary,
    EventsPoint,
    EventsSeries,
    Kpi,
    OptionalKpi,
    SeverityCounts,
    TopField,
    TopItem,
    TopList,
    Window,
)

WINDOW = timedelta(hours=24)
HOURS = 24
_MINUTES = WINDOW.total_seconds() / 60


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _hour_floor(value: datetime) -> datetime:
    return value.replace(minute=0, second=0, microsecond=0)


class DashboardService:
    def __init__(
        self, repository: DashboardRepository, clock: Callable[[], datetime] = _utcnow
    ) -> None:
        self._repo = repository
        self._clock = clock

    async def summary(self) -> DashboardSummary:
        now = self._clock()
        start, prev_start = now - WINDOW, now - 2 * WINDOW
        events, prev_events = (
            await self._repo.count_events(start, now),
            await self._repo.count_events(prev_start, start),
        )
        sev = await self._repo.alert_severity_counts(start, now)
        prev_sev = await self._repo.alert_severity_counts(prev_start, start)
        mttr, mttr_n = await self._repo.resolution_durations(start, now)
        prev_mttr, _ = await self._repo.resolution_durations(prev_start, start)
        return DashboardSummary(
            window=Window(from_=start, to=now),
            generated_at=now,
            events_per_minute=Kpi(
                value=round(events / _MINUTES, 2), previous=round(prev_events / _MINUTES, 2)
            ),
            events_total=Kpi(value=events, previous=prev_events),
            open_alerts=Kpi(value=await self._repo.count_open_alerts()),
            critical_alerts=Kpi(value=sev.get("critical", 0), previous=prev_sev.get("critical", 0)),
            open_incidents=Kpi(value=await self._repo.count_open_incidents()),
            mttr_minutes=_mttr(mttr, mttr_n, prev_mttr),
            alerts_by_severity=SeverityCounts(**sev),
        )

    def _hours(self) -> tuple[datetime, datetime, list[datetime]]:
        end = _hour_floor(self._clock()) + timedelta(hours=1)
        start = end - timedelta(hours=HOURS)
        return start, end, [start + timedelta(hours=i) for i in range(HOURS)]

    async def events_series(self) -> EventsSeries:
        start, end, buckets = self._hours()
        counts = await self._repo.events_by_hour(start, end)
        return EventsSeries(points=[EventsPoint(ts=b, value=counts.get(b, 0)) for b in buckets])

    async def alerts_series(self) -> AlertsSeries:
        start, end, buckets = self._hours()
        counts = await self._repo.alerts_by_hour(start, end)
        return AlertsSeries(
            points=[AlertsPoint(ts=b, **_severity_row(counts.get(b, {}))) for b in buckets]
        )

    async def top(self, field: TopField, limit: int) -> TopList:
        now = self._clock()
        rows = await self._repo.top(field, now - WINDOW, now, limit)
        return TopList(field=field, items=[TopItem(key=k, count=n) for k, n in rows])


def _severity_row(counts: dict[str, int]) -> dict[str, int]:
    return {name: counts.get(name, 0) for name in ("critical", "high", "medium", "low", "info")}


def _mttr(value: float | None, sample: int, previous: float | None) -> OptionalKpi:
    if value is None:
        return OptionalKpi(
            available=False,
            reason="No incidents were resolved in the last 24 hours.",
        )
    return OptionalKpi(
        available=True,
        value=round(value, 1),
        previous=None if previous is None else round(previous, 1),
        sample_size=sample,
    )
