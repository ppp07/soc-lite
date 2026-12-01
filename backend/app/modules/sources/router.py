"""External log-source registry.

Reads (with health metrics) need analyst or above; registering, editing, issuing and rotating
keys need admin. Key values are returned once, at creation or rotation, and never again.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status

from app.core.deps import get_client_ip
from app.core.request_id import get_request_id
from app.modules.api_keys.schemas import ApiKeyCreated
from app.modules.auth.deps import require_role
from app.modules.sources.deps import get_sources_service
from app.modules.sources.schemas import (
    KeyCreateRequest,
    RotateRequest,
    SourceCreate,
    SourceDetail,
    SourceList,
    SourceOut,
    SourceUpdate,
)
from app.modules.sources.service import SourcesService
from app.modules.users.schemas import Role, UserRecord

router = APIRouter(prefix="/sources", tags=["sources"])

Reader = Annotated[UserRecord, Depends(require_role(Role.ANALYST))]
Admin = Annotated[UserRecord, Depends(require_role(Role.ADMIN))]
Service = Annotated[SourcesService, Depends(get_sources_service)]


def _ctx(request: Request) -> dict[str, str | None]:
    return {"ip": get_client_ip(request), "request_id": get_request_id(request.scope)}


@router.get("", response_model=SourceList, summary="List sources with health metrics")
async def list_sources(_user: Reader, service: Service) -> SourceList:
    return await service.list_sources()


@router.post("", response_model=SourceOut, status_code=status.HTTP_201_CREATED)
async def create_source(
    data: SourceCreate, request: Request, admin: Admin, service: Service
) -> SourceOut:
    return await service.create(data, actor=admin, **_ctx(request))


@router.get("/{source_id}", response_model=SourceDetail, summary="One source and its keys")
async def get_source(source_id: str, _user: Reader, service: Service) -> SourceDetail:
    return await service.get(source_id)


@router.patch("/{source_id}", response_model=SourceOut, summary="Edit or enable/disable a source")
async def update_source(
    source_id: str, data: SourceUpdate, request: Request, admin: Admin, service: Service
) -> SourceOut:
    return await service.update(source_id, data, actor=admin, **_ctx(request))


@router.post(
    "/{source_id}/keys",
    response_model=ApiKeyCreated,
    status_code=status.HTTP_201_CREATED,
    summary="Issue an API key bound to this source (value returned once)",
)
async def create_key(
    source_id: str,
    data: KeyCreateRequest,
    request: Request,
    response: Response,
    admin: Admin,
    service: Service,
) -> ApiKeyCreated:
    response.headers["Cache-Control"] = "no-store"
    return await service.create_key(source_id, data.name, actor=admin, **_ctx(request))


@router.post(
    "/{source_id}/keys/{key_id}/rotate",
    response_model=ApiKeyCreated,
    status_code=status.HTTP_201_CREATED,
    summary="Issue a replacement key; the old one expires after a bounded grace period",
)
async def rotate_key(
    source_id: str,
    key_id: str,
    data: RotateRequest,
    request: Request,
    response: Response,
    admin: Admin,
    service: Service,
) -> ApiKeyCreated:
    response.headers["Cache-Control"] = "no-store"
    return await service.rotate_key(
        source_id, key_id, data.grace_hours, actor=admin, **_ctx(request)
    )
