"""Detection rules, alerts and on-demand evaluation.

Read access is viewer and above; changing rules or triggering a run is admin only. Alerts are
read-only here (lifecycle changes arrive with the alerts milestone). No endpoint performs
remediation: the engine only records alerts.
"""

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.common.pagination import DEFAULT_LIMIT, MAX_LIMIT
from app.core.deps import get_client_ip
from app.core.errors import ConflictError
from app.core.request_id import get_request_id
from app.modules.audit.deps import get_audit_service
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.auth.deps import require_role
from app.modules.detection.deps import (
    get_alerts_service,
    get_detection_service,
    get_rules_service,
)
from app.modules.detection.repository import AlertFilter
from app.modules.detection.schemas import (
    AlertDetail,
    AlertPage,
    AlertStatus,
    RuleList,
    RuleOut,
    RuleUpdate,
    RunSummary,
)
from app.modules.detection.service import AlertsService, DetectionService, RulesService
from app.modules.events.schemas import IpString, Severity
from app.modules.users.schemas import Role, UserRecord

RuleKey = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._]{0,63}$")]
TechniqueId = Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]

rules_router = APIRouter(
    prefix="/rules", tags=["detection"], dependencies=[Depends(require_role(Role.VIEWER))]
)
alerts_router = APIRouter(
    prefix="/alerts", tags=["detection"], dependencies=[Depends(require_role(Role.VIEWER))]
)
run_router = APIRouter(prefix="/detection", tags=["detection"])

AdminUser = Annotated[UserRecord, Depends(require_role(Role.ADMIN))]
Rules = Annotated[RulesService, Depends(get_rules_service)]
Alerts = Annotated[AlertsService, Depends(get_alerts_service)]


@rules_router.get("", response_model=RuleList, summary="List detection rules and their config")
async def list_rules(service: Rules) -> RuleList:
    return RuleList(items=await service.list_rules())


@rules_router.get("/{key}", response_model=RuleOut, summary="Get one detection rule")
async def get_rule(key: str, service: Rules) -> RuleOut:
    return await service.get_rule(key)


@rules_router.patch(
    "/{key}", response_model=RuleOut, summary="Enable/disable a rule or tune its parameters"
)
async def update_rule(
    key: str, body: RuleUpdate, request: Request, admin: AdminUser, service: Rules
) -> RuleOut:
    return await service.update_rule(
        key,
        body,
        actor=admin,
        ip=get_client_ip(request),
        request_id=get_request_id(request.scope),
    )


class AlertQuery(BaseModel):
    """Allow-listed query parameters; unknown parameters are rejected (422)."""

    model_config = ConfigDict(extra="forbid")

    severity: list[Severity] = Field(default_factory=list, max_length=5)
    min_severity: Severity | None = None
    status: list[AlertStatus] = Field(default_factory=list, max_length=5)
    rule_key: RuleKey | None = None
    technique_id: TechniqueId | None = None
    ip: IpString | None = None
    assignee: Annotated[str, Field(pattern=r"^([0-9a-f]{24}|unassigned)$")] | None = None
    start: datetime | None = Field(default=None, alias="from")  # created_at, inclusive
    end: datetime | None = Field(default=None, alias="to")  # created_at, exclusive
    sort: Literal["-created_at", "created_at"] = "-created_at"
    limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)
    cursor: str | None = Field(default=None, max_length=200)

    @model_validator(mode="after")
    def _check_range(self) -> "AlertQuery":
        for value in (self.start, self.end):
            if value is not None and value.tzinfo is None:
                msg = "'from'/'to' must include a timezone (e.g. 2026-11-29T00:00:00Z)"
                raise ValueError(msg)
        if self.start and self.end and self.start >= self.end:
            msg = "'from' must be earlier than 'to'"
            raise ValueError(msg)
        return self


@alerts_router.get("", response_model=AlertPage, summary="Search alerts (filters + pagination)")
async def list_alerts(query: Annotated[AlertQuery, Query()], service: Alerts) -> AlertPage:
    flt = AlertFilter(
        severities=tuple(query.severity),
        min_severity=query.min_severity,
        statuses=tuple(query.status),
        rule_key=query.rule_key,
        technique_id=query.technique_id,
        ip=query.ip,
        assignee_id=query.assignee if query.assignee not in (None, "unassigned") else None,
        unassigned=query.assignee == "unassigned",
        start=query.start,
        end=query.end,
    )
    return await service.search(
        flt, limit=query.limit, cursor=query.cursor, ascending=query.sort == "created_at"
    )


@alerts_router.get(
    "/{alert_id}", response_model=AlertDetail, summary="Get one alert with its evidence events"
)
async def get_alert(alert_id: str, service: Alerts) -> AlertDetail:
    return await service.get_alert(alert_id)


@run_router.post(
    "/run",
    response_model=RunSummary,
    summary="Evaluate all enabled rules now (admin). Records alerts only; takes no action.",
)
async def run_detection(
    request: Request,
    admin: AdminUser,
    service: Annotated[DetectionService, Depends(get_detection_service)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> RunSummary:
    lock = request.app.state.detection_lock
    if lock.locked():
        raise ConflictError("A detection run is already in progress.")

    async def record(outcome: AuditOutcome, details: dict[str, int]) -> None:
        await audit.record(
            AuditAction.DETECTION_RUN,
            outcome,
            actor_id=admin.id,
            actor_role=admin.role.value,
            ip=get_client_ip(request),
            request_id=get_request_id(request.scope),
            details=details,
        )

    async with lock:
        try:
            summary = await service.run()
        except Exception:
            # A run that fails part-way may still have written alerts: leave a trail.
            await record(AuditOutcome.FAILURE, {})
            raise
    # A run that lost a detection or a rule is not a clean success; the counts of what *was*
    # persisted stay in the record so a partial result is visible as such.
    errors = summary.rule_errors + summary.detection_errors
    details = {
        "alerts_created": summary.alerts_created,
        "alerts_updated": summary.alerts_updated,
        "detections": summary.detections,
    }
    if errors:
        details["rule_errors"] = summary.rule_errors
        details["detection_errors"] = summary.detection_errors
    await record(AuditOutcome.FAILURE if errors else AuditOutcome.SUCCESS, details)
    return summary
