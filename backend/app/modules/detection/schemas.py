"""API and storage schemas for alerts and detection rules."""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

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


class AlertEntities(BaseModel):
    ips: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)


class AlertOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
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


class AlertDetail(AlertOut):
    window_seconds: int
    rule_params: dict[str, Any]  # thresholds in force when the alert fired
    details: dict[str, Any]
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
