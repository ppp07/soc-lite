"""Simulated response endpoints (ADR-0019). Reads are viewer+, requesting and running analyst+,
approving and managing playbooks admin. Nothing here acts outside SOC-Lite."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from app.common.context import action_context
from app.common.pagination import DEFAULT_LIMIT, MAX_LIMIT
from app.modules.auth.deps import require_role
from app.modules.response.deps import get_response_service
from app.modules.response.schemas import (
    ActionTypeList,
    DecisionRequest,
    ExecutionDetail,
    ExecutionPage,
    ExecutionStatus,
    LaunchRequest,
    ObjectIdStr,
    PlaybookCreate,
    PlaybookOut,
    PlaybookPage,
    PlaybookUpdate,
    RejectRequest,
)
from app.modules.response.service import ResponseService
from app.modules.users.schemas import Role, UserRecord

router = APIRouter(prefix="/response", tags=["response (simulated)"])

Service = Annotated[ResponseService, Depends(get_response_service)]
Viewer = Annotated[UserRecord, Depends(require_role(Role.VIEWER))]
Analyst = Annotated[UserRecord, Depends(require_role(Role.ANALYST))]
Admin = Annotated[UserRecord, Depends(require_role(Role.ADMIN))]


class PlaybookQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    applicable_to: ObjectIdStr | None = None  # an incident id


class ExecutionQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: ObjectIdStr | None = None
    playbook_id: ObjectIdStr | None = None
    status: list[ExecutionStatus] = Field(default_factory=list, max_length=8)
    limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)
    cursor: str | None = Field(default=None, max_length=200)


@router.get("/actions", response_model=ActionTypeList, summary="The closed simulated action list")
async def list_actions(_viewer: Viewer, service: Service) -> ActionTypeList:
    return service.action_types()


@router.get("/playbooks", response_model=PlaybookPage, summary="List playbook definitions")
async def list_playbooks(
    query: Annotated[PlaybookQuery, Query()], _viewer: Viewer, service: Service
) -> PlaybookPage:
    return await service.list_playbooks(enabled=query.enabled, applicable_to=query.applicable_to)


@router.post(
    "/playbooks",
    response_model=PlaybookOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a playbook (admin)",
)
async def create_playbook(
    body: PlaybookCreate, request: Request, admin: Admin, service: Service
) -> PlaybookOut:
    return await service.create_playbook(body, action_context(request, admin))


@router.get("/playbooks/{playbook_id}", response_model=PlaybookOut, summary="One playbook")
async def get_playbook(playbook_id: str, _viewer: Viewer, service: Service) -> PlaybookOut:
    return await service.get_playbook(playbook_id)


@router.patch(
    "/playbooks/{playbook_id}",
    response_model=PlaybookOut,
    summary="Edit a playbook (admin). Past executions keep the definition they started with.",
)
async def update_playbook(
    playbook_id: str, body: PlaybookUpdate, request: Request, admin: Admin, service: Service
) -> PlaybookOut:
    return await service.update_playbook(playbook_id, body, action_context(request, admin))


@router.get("/executions", response_model=ExecutionPage, summary="Search executions")
async def list_executions(
    query: Annotated[ExecutionQuery, Query()], _viewer: Viewer, service: Service
) -> ExecutionPage:
    return await service.list_executions(
        incident_id=query.incident_id,
        playbook_id=query.playbook_id,
        statuses=tuple(query.status),
        limit=query.limit,
        cursor=query.cursor,
    )


@router.post(
    "/incidents/{incident_id}/executions",
    response_model=ExecutionDetail,
    status_code=status.HTTP_201_CREATED,
    summary="Request a simulated playbook run for an incident (analyst)",
)
async def launch(
    incident_id: str, body: LaunchRequest, request: Request, analyst: Analyst, service: Service
) -> ExecutionDetail:
    return await service.launch(incident_id, body, action_context(request, analyst))


@router.get("/executions/{execution_id}", response_model=ExecutionDetail, summary="One execution")
async def get_execution(execution_id: str, _viewer: Viewer, service: Service) -> ExecutionDetail:
    return await service.get_execution(execution_id)


@router.post(
    "/executions/{execution_id}/approve",
    response_model=ExecutionDetail,
    summary="Approve a pending execution (admin; never your own request unless configured)",
)
async def approve(
    execution_id: str, body: DecisionRequest, request: Request, admin: Admin, service: Service
) -> ExecutionDetail:
    return await service.approve(execution_id, body, action_context(request, admin))


@router.post(
    "/executions/{execution_id}/reject",
    response_model=ExecutionDetail,
    summary="Reject a pending execution (admin; a reason is required)",
)
async def reject(
    execution_id: str, body: RejectRequest, request: Request, admin: Admin, service: Service
) -> ExecutionDetail:
    return await service.reject(execution_id, body, action_context(request, admin))


@router.post(
    "/executions/{execution_id}/cancel",
    response_model=ExecutionDetail,
    summary="Cancel an execution (its requester or an admin)",
)
async def cancel(
    execution_id: str, body: DecisionRequest, request: Request, analyst: Analyst, service: Service
) -> ExecutionDetail:
    return await service.cancel(execution_id, body, action_context(request, analyst))


@router.post(
    "/executions/{execution_id}/run",
    response_model=ExecutionDetail,
    summary="Run an approved execution (analyst). Simulation only.",
)
async def run(
    execution_id: str, request: Request, analyst: Analyst, service: Service
) -> ExecutionDetail:
    return await service.run(execution_id, action_context(request, analyst))
