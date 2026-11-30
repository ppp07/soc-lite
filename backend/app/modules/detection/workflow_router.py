"""Alert investigation endpoints. Reading history is viewer+; every change is analyst+.

Changing an alert never changes what the detection engine recorded (evidence, fingerprint,
counts) and never acts on the monitored environment (ADR-0003).
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, status

from app.common.context import ActionContext, action_context
from app.common.pagination import DEFAULT_LIMIT, MAX_LIMIT
from app.modules.activity.schemas import ActivityOut, ActivityPage, NoteIn
from app.modules.auth.deps import require_role
from app.modules.detection.deps import get_alert_workflow_service
from app.modules.detection.schemas import (
    AlertDetail,
    AssignRequest,
    ReopenRequest,
    StatusChange,
)
from app.modules.detection.workflow import AlertWorkflowService
from app.modules.users.schemas import Role, UserRecord

router = APIRouter(prefix="/alerts", tags=["alert-workflow"])

Workflow = Annotated[AlertWorkflowService, Depends(get_alert_workflow_service)]
Analyst = Annotated[UserRecord, Depends(require_role(Role.ANALYST))]
Viewer = Annotated[UserRecord, Depends(require_role(Role.VIEWER))]


def _ctx(request: Request, actor: UserRecord) -> ActionContext:
    return action_context(request, actor)


@router.post("/{alert_id}/acknowledge", response_model=AlertDetail, summary="Acknowledge an alert")
async def acknowledge(
    alert_id: str, request: Request, analyst: Analyst, service: Workflow
) -> AlertDetail:
    return await service.acknowledge(alert_id, _ctx(request, analyst))


@router.post(
    "/{alert_id}/status",
    response_model=AlertDetail,
    summary="Move an alert along the workflow (closing requires a resolution reason)",
)
async def change_status(
    alert_id: str, body: StatusChange, request: Request, analyst: Analyst, service: Workflow
) -> AlertDetail:
    return await service.change_status(alert_id, body, _ctx(request, analyst))


@router.post("/{alert_id}/reopen", response_model=AlertDetail, summary="Reopen a closed alert")
async def reopen(
    alert_id: str, body: ReopenRequest, request: Request, analyst: Analyst, service: Workflow
) -> AlertDetail:
    return await service.reopen(alert_id, body, _ctx(request, analyst))


@router.put("/{alert_id}/assignee", response_model=AlertDetail, summary="Assign or unassign")
async def assign(
    alert_id: str, body: AssignRequest, request: Request, analyst: Analyst, service: Workflow
) -> AlertDetail:
    return await service.assign(alert_id, body, _ctx(request, analyst))


@router.post(
    "/{alert_id}/notes",
    response_model=ActivityOut,
    status_code=status.HTTP_201_CREATED,
    summary="Add an analyst note",
)
async def add_note(
    alert_id: str, body: NoteIn, request: Request, analyst: Analyst, service: Workflow
) -> ActivityOut:
    return await service.add_note(alert_id, body, _ctx(request, analyst))


@router.get("/{alert_id}/history", response_model=ActivityPage, summary="Notes and action history")
async def history(
    alert_id: str,
    _viewer: Viewer,
    service: Workflow,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
) -> ActivityPage:
    return await service.history(alert_id, limit=limit, cursor=cursor)
