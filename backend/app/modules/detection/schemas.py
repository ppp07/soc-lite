"""API and storage schemas for alerts and detection rules."""

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.modules.detection.mitre import MitreMapping
from app.modules.events.schemas import EventOut, Severity


class AlertStatus(StrEnum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"

    @property
    def is_open(self) -> bool:
        return self in OPEN_STATUSES


OPEN_STATUSES = frozenset({AlertStatus.NEW, AlertStatus.ACKNOWLEDGED, AlertStatus.IN_PROGRESS})


class AlertResolutionReason(StrEnum):
    REMEDIATED = "remediated"
    BENIGN_ACTIVITY = "benign_activity"
    DUPLICATE = "duplicate"
    ACCEPTED_RISK = "accepted_risk"
    RULE_TUNING_NEEDED = "rule_tuning_needed"
    TEST_ACTIVITY = "test_activity"
    OTHER = "other"


class AssigneeRef(BaseModel):
    id: str
    username: str


class IncidentRef(BaseModel):
    id: str
    reference: str


class AlertResolution(BaseModel):
    reason: AlertResolutionReason
    note: str | None = None
    resolved_by: str  # username at the time
    resolved_at: datetime


Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]


class StatusChange(BaseModel):
    """Move an alert along the workflow. Closing statuses require a resolution reason."""

    model_config = ConfigDict(extra="forbid")

    status: AlertStatus
    resolution: AlertResolutionReason | None = None
    note: Note | None = None

    @model_validator(mode="after")
    def _check(self) -> "StatusChange":
        closing = self.status in (AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE)
        if closing and self.resolution is None:
            msg = "A resolution reason is required to close an alert."
            raise ValueError(msg)
        if not closing and self.resolution is not None:
            msg = "A resolution applies only when closing an alert."
            raise ValueError(msg)
        if self.resolution is AlertResolutionReason.OTHER and not self.note:
            msg = "A note is required when the resolution is 'other'."
            raise ValueError(msg)
        return self


class ReopenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: Note


class AssignRequest(BaseModel):
    """``assignee_id: null`` clears the assignment."""

    model_config = ConfigDict(extra="forbid")

    assignee_id: str | None


class AlertEntities(BaseModel):
    ips: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)


class MlContribution(BaseModel):
    feature: str
    label: str
    value: float
    baseline: float
    z: float
    direction: Literal["higher", "lower"]


class MlAlertInfo(BaseModel):
    """What an analyst needs to judge a machine-learning alert. Advisory only."""

    model_version: str
    anomaly_score: float
    threshold: float
    training_data_kind: str
    window_start: datetime
    window_end: datetime
    contributions: list[MlContribution]
    explanation: str
    explanation_note: str


class AlertOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    source: Literal["rule", "ml"] = "rule"
    rule_key: str
    rule_name: str
    title: str
    description: str
    severity: Severity
    severity_reason: str
    status: AlertStatus
    first_seen: datetime
    last_seen: datetime
    count: int
    entities: AlertEntities
    mitre: list[MitreMapping]
    mitre_unmapped_reason: str | None = None
    evidence_event_ids: list[str]
    created_at: datetime
    updated_at: datetime
    assignee: AssigneeRef | None = None
    acknowledged_at: datetime | None = None
    acknowledged_by: str | None = None
    resolution: AlertResolution | None = None
    incident: IncidentRef | None = None


class AlertDetail(AlertOut):
    window_seconds: int
    rule_params: dict[str, Any]  # thresholds in force when the alert fired
    details: dict[str, Any]
    ml: MlAlertInfo | None = None
    evidence: list[EventOut]  # the linked events that still exist (retention may expire some)


class AlertPage(BaseModel):
    items: list[AlertOut]
    next_cursor: str | None = None


class RuleOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str
    name: str
    description: str
    enabled: bool
    params: dict[str, Any]
    default_params: dict[str, Any]
    # JSON Schema of ``params`` generated from the rule's own pydantic model, so a form can show
    # the real bounds without copying them. Informational: the server still validates every
    # update (Day 14, ADR-0016 section 5).
    params_schema: dict[str, Any] = Field(default_factory=dict)
    lookback_seconds: int
    mitre: list[MitreMapping]
    mitre_unmapped_reason: str | None = None
    attack_version: str
    updated_at: datetime | None = None
    updated_by: str | None = None


class RuleList(BaseModel):
    items: list[RuleOut]


class RuleUpdate(BaseModel):
    """Partial update: only ``enabled`` and/or ``params`` (validated against the rule's model)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    params: dict[str, Any] | None = None


class SkippedRule(BaseModel):
    """A rule that was not evaluated because its input could not be trusted."""

    rule_key: str
    reason: str  # "scan_truncated" | "entity_cap_exceeded"
    span_seconds: int | None = None  # history the rule needed
    event_limit: int | None = None  # the cap that was hit, when the reason is a truncated scan


class RunSummary(BaseModel):
    rules_evaluated: int
    rule_errors: int
    rules_skipped_incomplete_history: int = 0
    detection_errors: int = 0
    events_evaluated: int
    events_skipped_malformed: int
    scans_truncated: int
    detections: int
    alerts_created: int
    alerts_updated: int
    alerts_unchanged: int
    alerts_suppressed: int
    rules_skipped: list[SkippedRule] = []  # rules not evaluated, each with the reason
    late_events_evaluated: int = 0  # late arrivals (event time older than the lookback)
