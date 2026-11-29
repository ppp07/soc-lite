"""Admin-only management of machine ingestion credentials."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status

from app.core.request_id import get_request_id
from app.modules.api_keys.deps import get_api_keys_service
from app.modules.api_keys.schemas import ApiKeyCreate, ApiKeyCreated, ApiKeyList
from app.modules.api_keys.service import ApiKeysService
from app.modules.auth.deps import require_role
from app.modules.users.schemas import Role, UserRecord

router = APIRouter(prefix="/api-keys", tags=["api-keys"])

AdminUser = Annotated[UserRecord, Depends(require_role(Role.ADMIN))]
Service = Annotated[ApiKeysService, Depends(get_api_keys_service)]


@router.get("", response_model=ApiKeyList, summary="List API keys (never includes key values)")
async def list_keys(_admin: AdminUser, service: Service) -> ApiKeyList:
    return ApiKeyList(items=[k.public() for k in await service.list_keys()])


@router.post(
    "",
    response_model=ApiKeyCreated,
    status_code=status.HTTP_201_CREATED,
    summary="Create an API key; the key value is returned once",
)
async def create_key(
    data: ApiKeyCreate, request: Request, response: Response, admin: AdminUser, service: Service
) -> ApiKeyCreated:
    response.headers["Cache-Control"] = "no-store"
    return await service.create(
        data,
        actor=admin,
        ip=request.client.host if request.client else None,
        request_id=get_request_id(request.scope),
    )


@router.delete("/{key_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Revoke an API key")
async def revoke_key(key_id: str, request: Request, admin: AdminUser, service: Service) -> None:
    await service.revoke(
        key_id,
        actor=admin,
        ip=request.client.host if request.client else None,
        request_id=get_request_id(request.scope),
    )
