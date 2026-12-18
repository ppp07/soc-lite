from typing import Annotated

from fastapi import APIRouter, Cookie, Depends, Request, Response
from fastapi.responses import JSONResponse

from app.core.config import Settings
from app.core.deps import get_app_settings, get_client_ip
from app.core.errors import AppError, problem_response
from app.core.request_id import get_request_id
from app.modules.auth.deps import (
    CurrentUser,
    enforce_login_rate_limit,
    enforce_refresh_rate_limit,
    get_auth_service,
    require_csrf_protection,
    require_trusted_login_origin,
)
from app.modules.auth.refresh_service import IssuedToken
from app.modules.auth.schemas import LoginRequest, TokenResponse
from app.modules.auth.service import AuthService, RefreshConflictError, RefreshRejectedError
from app.modules.users.schemas import UserPublic

router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_COOKIE = "soc_refresh"
# The cookie is only ever sent to the auth endpoints (login/refresh/logout), never to the API.
_COOKIE_PATH_SUFFIX = "/auth"

Service = Annotated[AuthService, Depends(get_auth_service)]
Settings_ = Annotated[Settings, Depends(get_app_settings)]


def _cookie_path(settings: Settings) -> str:
    return f"{settings.api_v1_prefix}{_COOKIE_PATH_SUFFIX}"


def _set_refresh_cookie(response: Response, settings: Settings, token: IssuedToken) -> None:
    response.set_cookie(
        REFRESH_COOKIE,
        token.raw,
        max_age=token.max_age_seconds,
        path=_cookie_path(settings),
        httponly=True,
        secure=settings.refresh_cookie_is_secure,
        samesite="strict",
    )
    response.headers["Cache-Control"] = "no-store"


def _clear_refresh_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        REFRESH_COOKIE,
        path=_cookie_path(settings),
        httponly=True,
        secure=settings.refresh_cookie_is_secure,
        samesite="strict",
    )
    response.headers["Cache-Control"] = "no-store"


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(enforce_login_rate_limit), Depends(require_trusted_login_origin)],
    summary="Exchange username/password for an access token and a refresh cookie",
)
async def login(
    data: LoginRequest,
    request: Request,
    response: Response,
    service: Service,
    settings: Settings_,
) -> TokenResponse:
    session = await service.login(
        data.username,
        data.password,
        ip=get_client_ip(request),
        request_id=get_request_id(request.scope),
        user_agent=request.headers.get("user-agent"),
    )
    _set_refresh_cookie(response, settings, session.refresh)
    return session.response


@router.post(
    "/refresh",
    response_model=TokenResponse,
    dependencies=[Depends(enforce_refresh_rate_limit), Depends(require_csrf_protection)],
    summary="Rotate the refresh cookie and issue a new access token",
)
async def refresh(
    request: Request,
    response: Response,
    service: Service,
    settings: Settings_,
    cookie: Annotated[str | None, Cookie(alias=REFRESH_COOKIE)] = None,
) -> TokenResponse | JSONResponse:
    try:
        session = await service.refresh(
            cookie,
            ip=get_client_ip(request),
            request_id=get_request_id(request.scope),
            user_agent=request.headers.get("user-agent"),
        )
    except AppError as exc:
        failure = problem_response(
            request,
            status_code=exc.status_code,
            slug=exc.problem_slug,
            title=exc.title,
            detail=exc.detail,
            headers={"WWW-Authenticate": "Bearer"} if exc.status_code == 401 else None,
        )
        if isinstance(exc, RefreshRejectedError) and exc.revoked_user_id is not None:
            request.app.state.realtime.disconnect_user(exc.revoked_user_id)
        if isinstance(exc, RefreshConflictError):
            failure.headers["Cache-Control"] = "no-store"  # keep the winner's new cookie
        else:
            _clear_refresh_cookie(failure, settings)  # drop the dead cookie
        return failure
    _set_refresh_cookie(response, settings, session.refresh)
    return session.response


@router.post(
    "/logout",
    status_code=204,
    dependencies=[Depends(enforce_refresh_rate_limit), Depends(require_csrf_protection)],
    summary="Revoke the current refresh-token family and clear the cookie",
)
async def logout(
    request: Request,
    response: Response,
    service: Service,
    settings: Settings_,
    cookie: Annotated[str | None, Cookie(alias=REFRESH_COOKIE)] = None,
) -> None:
    user_id = await service.logout(
        cookie, ip=get_client_ip(request), request_id=get_request_id(request.scope)
    )
    if user_id is not None:
        # Open live streams of this user end now rather than at access-token expiry. Their other
        # devices simply refresh and reconnect.
        request.app.state.realtime.disconnect_user(user_id)
    _clear_refresh_cookie(response, settings)


@router.get("/me", response_model=UserPublic, summary="Current user profile")
async def me(user: CurrentUser) -> UserPublic:
    return user.public()
