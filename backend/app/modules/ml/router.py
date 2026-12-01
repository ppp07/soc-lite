"""ML endpoints. Read status: viewer+. Verdicts on ML alerts: analyst+. Starting a run: admin.

There is deliberately no endpoint to upload, select, train or delete a model: artifacts are
created by the operator CLI and trusted only through the hash in the manifest (ADR-0006).
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel

from app.common.context import ActionContext, action_context
from app.modules.auth.deps import require_role
from app.modules.ml.deps import get_ml_service
from app.modules.ml.schemas import MlFeedbackIn, MlFeedbackOut, MlStatus
from app.modules.ml.service_status import MlService
from app.modules.users.schemas import Role, UserRecord

router = APIRouter(tags=["ml"])
Service = Annotated[MlService, Depends(get_ml_service)]
Viewer = Annotated[UserRecord, Depends(require_role(Role.VIEWER))]
Analyst = Annotated[UserRecord, Depends(require_role(Role.ANALYST))]
Admin = Annotated[UserRecord, Depends(require_role(Role.ADMIN))]


class RunAccepted(BaseModel):
    status: str = "started"


def _ctx(request: Request, actor: UserRecord) -> ActionContext:
    return action_context(request, actor)


@router.get("/ml/status", response_model=MlStatus, summary="ML model, last run and feedback status")
async def ml_status(_viewer: Viewer, service: Service) -> MlStatus:
    return await service.status()


@router.post(
    "/ml/run",
    response_model=RunAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Start an ML scoring run in the background (returns immediately)",
)
async def start_run(request: Request, admin: Admin, service: Service) -> RunAccepted:
    await service.start_run(_ctx(request, admin))
    return RunAccepted()


@router.put(
    "/alerts/{alert_id}/ml-feedback",
    response_model=MlFeedbackOut,
    summary="Record your verdict on an ML alert (true positive, false positive or unsure)",
)
async def ml_feedback(
    alert_id: str, body: MlFeedbackIn, request: Request, analyst: Analyst, service: Service
) -> MlFeedbackOut:
    return await service.submit_feedback(alert_id, body, _ctx(request, analyst))
