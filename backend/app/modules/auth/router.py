from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.core.deps import get_client_ip
from app.core.request_id import get_request_id
from app.modules.auth.deps import CurrentUser, enforce_login_rate_limit, get_auth_service
from app.modules.auth.schemas import LoginRequest, TokenResponse
from app.modules.auth.service import AuthService
from app.modules.users.schemas import UserPublic

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(enforce_login_rate_limit)],
    summary="Exchange username/password for a short-lived access token",
)
async def login(
    data: LoginRequest, request: Request, service: Annotated[AuthService, Depends(get_auth_service)]
) -> TokenResponse:
    return await service.login(
        data.username,
        data.password,
        ip=get_client_ip(request),
        request_id=get_request_id(request.scope),
    )


@router.get("/me", response_model=UserPublic, summary="Current user profile")
async def me(user: CurrentUser) -> UserPublic:
    return user.public()
