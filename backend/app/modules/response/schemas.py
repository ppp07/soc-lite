"""Playbook and execution schemas (ADR-0019). A definition is validated as a whole, so a stored
playbook is always runnable: every step references a known action with normalized parameters,
dependencies point at earlier steps, and impactful actions can never skip approval."""

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.modules.events.schemas import Severity
from app.modules.incidents.schemas import IncidentStatus
from app.modules.response.actions import ACTIONS, ActionType, normalize_params

MAX_STEPS = 20
MAX_DEPENDENCIES = 5
STEP_ID = r"^[a-z][a-z0-9_]{0,31}$"
RUNNABLE_INCIDENT_STATUSES = frozenset(
    {IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED}
)

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=80)]
Description = Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)]
Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
ObjectIdStr = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{24}$")]


class ExecutionStatus(StrEnum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIALLY_COMPLETED = "partially_completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class StepStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


class ConditionType(StrEnum):
    HAS_IPS = "has_ips"
    HAS_USERS = "has_users"
    SEVERITY_AT_LEAST = "severity_at_least"


class StepCondition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    type: ConditionType
    value: Severity | None = None

    @model_validator(mode="after")
    def _value(self) -> "StepCondition":
        if (self.type is ConditionType.SEVERITY_AT_LEAST) != (self.value is not None):
            msg = "a severity is required for severity_at_least and not allowed otherwise"
            raise ValueError(msg)
        return self


class StepDef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, StringConstraints(pattern=STEP_ID)]
    action: ActionType
    params: dict[str, Any] = Field(default_factory=dict)
    depends_on: list[Annotated[str, StringConstraints(pattern=STEP_ID)]] = Field(
        default_factory=list, max_length=MAX_DEPENDENCIES
    )
    condition: StepCondition | None = None

    @model_validator(mode="after")
    def _normalize(self) -> "StepDef":
        try:
            self.params = normalize_params(self.action, self.params)
        except ValueError as exc:  # includes pydantic.ValidationError
            first = str(exc).splitlines()[1:3]
            msg = f"step '{self.id}': invalid parameters ({' '.join(first).strip()[:200]})"
            raise ValueError(msg) from None
        return self


class PlaybookBody(BaseModel):
    """What an admin edits. ``steps`` run in order; ``depends_on`` may name earlier steps only."""

    model_config = ConfigDict(extra="forbid")

    name: Name
    description: Description = ""
    enabled: bool = True
    severities: list[Severity] = Field(min_length=1, max_length=5)
    incident_statuses: list[IncidentStatus] = Field(
        default_factory=lambda: [
            IncidentStatus.OPEN,
            IncidentStatus.INVESTIGATING,
            IncidentStatus.CONTAINED,
        ],
        min_length=1,
    )
    requires_approval: bool = True
    steps: list[StepDef] = Field(min_length=1, max_length=MAX_STEPS)

    @field_validator("severities", "incident_statuses")
    @classmethod
    def _unique(cls, value: list[Any]) -> list[Any]:
        if len(set(value)) != len(value):
            msg = "values must not repeat"
            raise ValueError(msg)
        return value

    @field_validator("incident_statuses")
    @classmethod
    def _runnable(cls, value: list[IncidentStatus]) -> list[IncidentStatus]:
        if not set(value) <= RUNNABLE_INCIDENT_STATUSES:
            msg = "a playbook can only apply to open, investigating or contained incidents"
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _graph(self) -> "PlaybookBody":
        seen: set[str] = set()
        for step in self.steps:
            if step.id in seen:
                msg = f"duplicate step id '{step.id}'"
                raise ValueError(msg)
            for dep in step.depends_on:
                if dep not in seen:  # earlier steps only: no cycles, no forward references
                    msg = f"step '{step.id}' depends on '{dep}', which is not an earlier step"
                    raise ValueError(msg)
            if len(set(step.depends_on)) != len(step.depends_on):
                msg = f"step '{step.id}' repeats a dependency"
                raise ValueError(msg)
            seen.add(step.id)
        impactful = [s.id for s in self.steps if ACTIONS[s.action].impactful]
        if impactful and not self.requires_approval:
            msg = f"requires_approval cannot be false: step(s) {', '.join(impactful)} are impactful"
            raise ValueError(msg)
        return self


class PlaybookCreate(PlaybookBody):
    pass


class PlaybookUpdate(BaseModel):
    """Partial edit. ``expected_version`` is required so two admins cannot overwrite each other."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    name: Name | None = None
    description: Description | None = None
    enabled: bool | None = None
    severities: list[Severity] | None = None
    incident_statuses: list[IncidentStatus] | None = None
    requires_approval: bool | None = None
    steps: list[StepDef] | None = None

    @model_validator(mode="after")
    def _something(self) -> "PlaybookUpdate":
        if not (self.model_fields_set - {"expected_version"}):
            msg = "Provide at least one field to change."
            raise ValueError(msg)
        return self


class PlaybookOut(PlaybookBody):
    id: str
    version: int
    definition_hash: str
    created_by: str
    created_at: datetime
    updated_by: str
    updated_at: datetime


class PlaybookPage(BaseModel):
    items: list[PlaybookOut]


class ActionTypeOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: ActionType
    label: str
    description: str
    impactful: bool
    simulated: Literal[True] = True
    params_schema: dict[str, Any]


class ActionTypeList(BaseModel):
    items: list[ActionTypeOut]
    notice: str


# --- executions -------------------------------------------------------------------------------


class LaunchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    playbook_id: ObjectIdStr
    note: Note | None = None


class DecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: Note | None = None


class RejectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: Note  # a rejection must say why


class UserRef(BaseModel):
    id: str
    username: str


class StepOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    action: ActionType
    label: str
    status: StepStatus
    depends_on: list[str]
    condition: StepCondition | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    skipped_reason: str | None = None
    error: str | None = None
    result: dict[str, Any] | None = None


class ApprovalOut(BaseModel):
    required: bool
    decision: Literal["approved", "rejected"] | None = None
    decided_by: UserRef | None = None
    decided_at: datetime | None = None
    note: str | None = None


class StepSummary(BaseModel):
    total: int
    completed: int
    failed: int
    skipped: int
    cancelled: int


class ExecutionOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    reference: str
    incident: dict[str, str]  # id, reference
    playbook: dict[str, Any]  # id, name, version, definition_hash
    status: ExecutionStatus
    requested_by: UserRef
    requested_at: datetime
    note: str | None = None
    approval: ApprovalOut
    started_at: datetime | None = None
    finished_at: datetime | None = None
    cancel_requested: bool = False
    cancelled_by: UserRef | None = None
    steps: list[StepOut]
    summary: StepSummary
    # Always true and always "none": stated on every record so no consumer can mistake a result.
    simulated: Literal[True] = True
    real_world_effect: Literal["none"] = "none"
    notice: str = (
        "Simulation only. Nothing here changed a real firewall, account or endpoint, "
        "and no real message was sent."
    )


class ExecutionDetail(ExecutionOut):
    playbook_snapshot: dict[str, Any]


class ExecutionPage(BaseModel):
    items: list[ExecutionOut]
    next_cursor: str | None = None
