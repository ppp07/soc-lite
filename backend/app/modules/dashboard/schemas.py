"""Dashboard response models.

Every number here is computed from stored data. A metric the data cannot support is reported
as unavailable (``available=false`` plus a reason), never estimated or defaulted to zero.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

TopField = Literal["source_ip", "user"]
SeriesMetric = Literal["events", "alerts"]


class Window(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_: datetime = Field(serialization_alias="from")
    to: datetime


class Kpi(BaseModel):
    """``previous`` is the same measure over the prior window; null when history is not stored."""

    model_config = ConfigDict(extra="forbid")

    value: float
    previous: float | None = None


class OptionalKpi(BaseModel):
    """A KPI that may be unavailable (no qualifying data in the window)."""

    model_config = ConfigDict(extra="forbid")

    available: bool
    value: float | None = None
    previous: float | None = None
    sample_size: int = 0
    reason: str | None = None


class SeverityCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class DashboardSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    window: Window
    generated_at: datetime
    events_per_minute: Kpi  # mean over the window
    events_total: Kpi
    open_alerts: Kpi  # snapshot now; `previous` is null (open-state history is not stored)
    critical_alerts: Kpi  # alerts created in the window with critical severity
    open_incidents: Kpi  # snapshot now; `previous` is null
    mttr_minutes: OptionalKpi  # incident created -> resolved, for incidents resolved in window
    alerts_by_severity: SeverityCounts  # alerts created in the window


class EventsPoint(BaseModel):
    ts: datetime
    value: int


class AlertsPoint(BaseModel):
    ts: datetime
    critical: int
    high: int
    medium: int
    low: int
    info: int


class EventsSeries(BaseModel):
    metric: Literal["events"] = "events"
    interval: Literal["hour"] = "hour"
    points: list[EventsPoint]


class AlertsSeries(BaseModel):
    metric: Literal["alerts"] = "alerts"
    interval: Literal["hour"] = "hour"
    points: list[AlertsPoint]


class TopItem(BaseModel):
    key: str
    count: int


class TopList(BaseModel):
    field: TopField
    items: list[TopItem]
