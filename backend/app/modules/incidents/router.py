"""Incident endpoints. Reads are viewer+, every change is analyst+ (admin-only where noted).

Closing an incident never modifies its alerts. No endpoint takes action outside SOC-Lite.
"""

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.common.context import action_context
from app.common.pagination import DEFAULT_LIMIT, MAX_LIMIT
from app.modules.activity.schemas import ActivityOut, ActivityPage, NoteIn
from app.modules.auth.deps import require_role
from app.modules.events.schemas import Severity
from app.modules.incidents.deps import get_incidents_service
from app.modules.incidents.repository import IncidentFilter
from app.modules.incidents.schemas import (
    AssignRequest,
    IncidentCreate,
    IncidentDetail,
    IncidentPage,
    IncidentStatus,
    IncidentStatusChange,
    IncidentUpdate,
    LinkAlertsRequest,
    Priority,
)
from app.modules.incidents.service import IncidentsService
from app.modules.users.schemas import Role, UserRecord

router = APIRouter(prefix="/incidents", tags=["incidents"])

Service = Annotated[IncidentsService, Depends(get_incidents_service)]
Analyst = Annotated[UserRecord, Depends(require_role(Role.ANALYST))]
Viewer = Annotated[UserRecord, Depends(require_role(Role.VIEWER))]


class IncidentQuery(BaseModel):
    """Allow-listed query parameters; unknown parameters are rejected (422)."""

    model_config = ConfigDict(extra="forbid")

    status: list[IncidentStatus] = Field(default_factory=list, max_length=5)
    severity: list[Severity] = Field(default_factory=list, max_length=5)
    priority: list[Priority] = Field(default_factory=list, max_length=4)
    assignee: Annotated[str, Field(pattern=r"^([0-9a-f]{24}|unassigned)$")] | None = None
    start: datetime | None = Field(default=None, alias="from")
    end: datetime | None = Field(default=None, alias="to")
    sort: Literal["-created_at", "created_at"] = "-created_at"
    limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)
    cursor: str | None = Field(default=None, max_length=200)

    @model_validator(mode="after")
    def _check_range(self) -> "IncidentQuery":
        for value in (self.start, self.end):
            if value is not None and value.tzinfo is None:
                msg = "'from'/'to' must include a timezone (e.g. 2026-11-29T00:00:00Z)"
                raise ValueError(msg)
        if self.start and self.end and self.start >= self.end:
            msg = "'from' must be earlier than 'to'"
            raise ValueError(msg)
        return self


@router.get("", response_model=IncidentPage, summary="Search incidents (filters + pagination)")
async def list_incidents(
    query: Annotated[IncidentQuery, Query()], _viewer: Viewer, service: Service
) -> IncidentPage:
    flt = IncidentFilter(
        statuses=tuple(query.status),
        severities=tuple(query.severity),
        priorities=tuple(query.priority),
        assignee_id=query.assignee if query.assignee not in (None, "unassigned") else None,
        unassigned=query.assignee == "unassigned",
        start=query.start,
        end=query.end,
    )
    return await service.search(
        flt, limit=query.limit, cursor=query.cursor, ascending=query.sort == "created_at"
    )


@router.post(
    "",
    response_model=IncidentDetail,
    status_code=status.HTTP_201_CREATED,
    summary="Create an incident, optionally from existing alerts",
)
async def create_incident(
    body: IncidentCreate, request: Request, analyst: Analyst, service: Service
) -> IncidentDetail:
    return await service.create(body, action_context(request, analyst))


@router.get(
    "/{incident_id}", response_model=IncidentDetail, summary="Incident with its linked alerts"
)
async def get_incident(incident_id: str, _viewer: Viewer, service: Service) -> IncidentDetail:
    return await service.get(incident_id)


@router.patch("/{incident_id}", response_model=IncidentDetail, summary="Edit title/severity/...")
async def update_incident(
    incident_id: str, body: IncidentUpdate, request: Request, analyst: Analyst, service: Service
) -> IncidentDetail:
    return await service.update(incident_id, body, action_context(request, analyst))


@router.put("/{incident_id}/assignee", response_model=IncidentDetail, summary="Assign or unassign")
async def assign_incident(
    incident_id: str, body: AssignRequest, request: Request, analyst: Analyst, service: Service
) -> IncidentDetail:
    return await service.assign(incident_id, body, action_context(request, analyst))


@router.post(
    "/{incident_id}/status",
    response_model=IncidentDetail,
    summary="Change status (resolve needs details, close needs a note; reopening a closed "
    "incident is admin only)",
)
async def change_status(
    incident_id: str,
    body: IncidentStatusChange,
    request: Request,
    analyst: Analyst,
    service: Service,
) -> IncidentDetail:
    return await service.change_status(incident_id, body, action_context(request, analyst))


@router.post("/{incident_id}/alerts", response_model=IncidentDetail, summary="Link more alerts")
async def link_alerts(
    incident_id: str,
    body: LinkAlertsRequest,
    request: Request,
    analyst: Analyst,
    service: Service,
) -> IncidentDetail:
    return await service.link_alerts(incident_id, body, action_context(request, analyst))


@router.delete(
    "/{incident_id}/alerts/{alert_id}",
    response_model=IncidentDetail,
    summary="Unlink an alert (the alert itself is untouched)",
)
async def unlink_alert(
    incident_id: str, alert_id: str, request: Request, analyst: Analyst, service: Service
) -> IncidentDetail:
    return await service.unlink_alert(incident_id, alert_id, action_context(request, analyst))


@router.post(
    "/{incident_id}/notes",
    response_model=ActivityOut,
    status_code=status.HTTP_201_CREATED,
    summary="Add an analyst note",
)
async def add_note(
    incident_id: str, body: NoteIn, request: Request, analyst: Analyst, service: Service
) -> ActivityOut:
    return await service.add_note(incident_id, body, action_context(request, analyst))


@router.get("/{incident_id}/timeline", response_model=ActivityPage, summary="Notes and history")
async def timeline(
    incident_id: str,
    _viewer: Viewer,
    service: Service,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
) -> ActivityPage:
    return await service.timeline(incident_id, limit=limit, cursor=cursor)
