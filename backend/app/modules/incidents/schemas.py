"""Incident API and storage schemas. An incident is a case that groups related alerts."""

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.modules.detection.schemas import AlertOut, AssigneeRef
from app.modules.events.schemas import Severity

MAX_ALERTS_PER_REQUEST = 50
MAX_ALERTS_PER_INCIDENT = 500  # keeps the detail view complete; enforced when linking

AlertIdStr = Annotated[str, Field(pattern=r"^[0-9a-f]{24}$")]
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=200)]
Description = Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)]
Detail = Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=4000)]
Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class Priority(StrEnum):
    P1 = "p1"
    P2 = "p2"
    P3 = "p3"
    P4 = "p4"


class ResolutionType(StrEnum):
    REMEDIATED = "remediated"
    FALSE_ALARM = "false_alarm"
    BENIGN = "benign"
    RISK_ACCEPTED = "risk_accepted"
    OTHER = "other"


class ResolutionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: ResolutionType
    summary: Detail
    root_cause: Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000)] | None = (
        None
    )


class ResolutionOut(ResolutionIn):
    resolved_by: str
    resolved_at: datetime


class ClosureOut(BaseModel):
    note: str
    closed_by: str
    closed_at: datetime


class IncidentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: Title
    description: Description = ""
    severity: Severity | None = None  # default: the highest severity among the alerts
    priority: Priority | None = None  # default: derived from severity
    alert_ids: list[AlertIdStr] = Field(default_factory=list, max_length=MAX_ALERTS_PER_REQUEST)

    @model_validator(mode="after")
    def _unique(self) -> "IncidentCreate":
        if len(set(self.alert_ids)) != len(self.alert_ids):
            msg = "alert_ids must not contain duplicates."
            raise ValueError(msg)
        return self


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: Title | None = None
    description: Description | None = None
    severity: Severity | None = None
    priority: Priority | None = None

    @model_validator(mode="after")
    def _something(self) -> "IncidentUpdate":
        if not self.model_fields_set or all(
            getattr(self, f) is None for f in self.model_fields_set
        ):
            msg = "Provide at least one field to update."
            raise ValueError(msg)
        return self


class IncidentStatusChange(BaseModel):
    """Resolving needs structured resolution details; closing needs a closure note."""

    model_config = ConfigDict(extra="forbid")

    status: IncidentStatus
    resolution: ResolutionIn | None = None
    note: Note | None = None

    @model_validator(mode="after")
    def _check(self) -> "IncidentStatusChange":
        if (self.status is IncidentStatus.RESOLVED) != (self.resolution is not None):
            msg = "Resolution details are required when (and only when) resolving an incident."
            raise ValueError(msg)
        if self.status is IncidentStatus.CLOSED and not self.note:
            msg = "A closure note is required to close an incident."
            raise ValueError(msg)
        return self


class AssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assignee_id: str | None


class LinkAlertsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_ids: Annotated[list[AlertIdStr], Field(min_length=1, max_length=MAX_ALERTS_PER_REQUEST)]

    @model_validator(mode="after")
    def _unique(self) -> "LinkAlertsRequest":
        if len(set(self.alert_ids)) != len(self.alert_ids):
            msg = "alert_ids must not contain duplicates."
            raise ValueError(msg)
        return self


class IncidentEntities(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ips: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)


class CorrelationSignal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["source_ip", "account"]
    value: str


class AlertCorrelation(BaseModel):
    """Why one alert is in an incident (ADR-0018). Manual links have no signals."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str
    method: Literal["auto", "manual"]
    role: str  # seed | related | supporting | attached | manual
    matched: str | None = None  # alert id, or incident reference when attached
    signals: list[CorrelationSignal] = Field(default_factory=list)
    gap_seconds: int | None = None
    linked_at: datetime


class IncidentOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    reference: str
    title: str
    description: str
    severity: Severity
    priority: Priority
    status: IncidentStatus
    assignee: AssigneeRef | None = None
    alert_count: int
    created_by: str
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None = None
    closed_at: datetime | None = None
    resolution: ResolutionOut | None = None
    closure: ClosureOut | None = None
    origin: Literal["manual", "auto"] = "manual"
    entities: IncidentEntities = Field(default_factory=IncidentEntities)
    first_alert_at: datetime | None = None
    last_alert_at: datetime | None = None
    # An automatic incident that continues an earlier resolved or closed one names it here.
    related_reference: str | None = None


class IncidentDetail(IncidentOut):
    alerts: list[AlertOut]
    correlation: list[AlertCorrelation] = Field(default_factory=list)


class CorrelationSummary(BaseModel):
    """Result of one correlation run."""

    model_config = ConfigDict(extra="forbid")

    alerts_considered: int
    alerts_truncated: bool
    incidents_created: int
    alerts_attached: int
    incidents_reopened: int
    conflicts: int  # lost a race or hit a cap; converges on the next run
    errors: int
    left_ungrouped: int


class IncidentPage(BaseModel):
    items: list[IncidentOut]
    next_cursor: str | None = None
