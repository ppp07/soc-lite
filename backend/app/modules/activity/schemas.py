"""Append-only case history shared by alerts and incidents (notes, assignments, transitions)."""

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

MAX_NOTE_LENGTH = 4000


class TargetType(StrEnum):
    ALERT = "alert"
    INCIDENT = "incident"


class ActivityKind(StrEnum):
    NOTE = "note"
    ACKNOWLEDGED = "acknowledged"
    ASSIGNED = "assigned"
    UNASSIGNED = "unassigned"
    STATUS_CHANGED = "status_changed"
    REOPENED = "reopened"
    CREATED = "created"
    UPDATED = "updated"
    ALERT_LINKED = "alert_linked"
    ALERT_UNLINKED = "alert_unlinked"
    INCIDENT_LINKED = "incident_linked"  # recorded on the alert side
    INCIDENT_UNLINKED = "incident_unlinked"
    RESPONSE_REQUESTED = "response_requested"  # simulated playbook run, incident side
    RESPONSE_APPROVED = "response_approved"
    RESPONSE_REJECTED = "response_rejected"
    RESPONSE_CANCELLED = "response_cancelled"
    RESPONSE_FINISHED = "response_finished"


def _strip_controls(value: object) -> object:
    """Keep newlines/tabs, drop other control characters (notes are analyst-typed free text)."""
    if not isinstance(value, str):
        return value
    cleaned = "".join(c for c in value if c in "\n\t" or c.isprintable())
    return cleaned.strip()


class NoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: Annotated[str, StringConstraints(min_length=1, max_length=MAX_NOTE_LENGTH)]

    @field_validator("text", mode="before")
    @classmethod
    def _clean(cls, value: object) -> object:
        return _strip_controls(value)


class ActivityOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    kind: ActivityKind
    actor_id: str
    actor_username: str
    ts: datetime
    text: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class ActivityPage(BaseModel):
    items: list[ActivityOut]
    next_cursor: str | None = None
