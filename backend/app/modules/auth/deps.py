"""Authentication and role-based authorization dependencies.

``require_role`` is the single way routes declare who may call them. The user (and thus role
and active flag) is re-read from the database on every request, so deactivation or demotion
takes effect immediately rather than when the access token expires.
"""

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.core.deps import get_app_settings, get_client_ip, get_rate_limit_key
from app.core.errors import PermissionDeniedError, TooManyRequestsError, UnauthorizedError
from app.core.request_id import get_request_id
from app.core.security import TokenClaims, decode_access_token
from app.db.client import Document
from app.db.deps import get_database
from app.modules.audit.deps import get_audit_service
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.auth.refresh_repository import RefreshTokensRepository
from app.modules.auth.refresh_service import RefreshService
from app.modules.auth.service import AuthService
from app.modules.users.deps import get_users_service
from app.modules.users.schemas import Role, UserRecord
from app.modules.users.service import UsersService

_bearer = HTTPBearer(auto_error=False)


def get_auth_service(
    settings: Annotated[Settings, Depends(get_app_settings)],
    users: Annotated[UsersService, Depends(get_users_service)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
) -> AuthService:
    refresh = RefreshService(settings, RefreshTokensRepository(database))
    return AuthService(settings, users, audit, refresh)


async def get_access_claims(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> TokenClaims:
    if credentials is None:
        raise UnauthorizedError
    return decode_access_token(settings, credentials.credentials)


async def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    users: Annotated[UsersService, Depends(get_users_service)],
) -> UserRecord:
    if credentials is None:
        raise UnauthorizedError
    claims = decode_access_token(settings, credentials.credentials)
    user = await users.get_active_user(claims.user_id)
    if user is None:
        raise UnauthorizedError("Invalid or expired token.")
    changed = user.tokens_valid_from
    # JWT ``iat`` has whole-second resolution, so a token minted in the same second as the
    # change is rejected too (fail closed); a fresh login a moment later is unaffected.
    if changed is not None and claims.issued_at <= changed.replace(microsecond=0):
        raise UnauthorizedError("Invalid or expired token.")
    return user


CurrentUser = Annotated[UserRecord, Depends(get_current_user)]


def require_role(minimum: Role) -> Callable[..., Awaitable[UserRecord]]:
    """Dependency factory: the caller's role must be at least ``minimum``."""

    async def checker(
        request: Request,
        user: CurrentUser,
        audit: Annotated[AuditService, Depends(get_audit_service)],
    ) -> UserRecord:
        if not user.role.satisfies(minimum):
            await audit.record(
                AuditAction.AUTHZ_DENIED,
                AuditOutcome.DENIED,
                actor_id=user.id,
                actor_role=user.role.value,
                ip=get_client_ip(request),
                request_id=get_request_id(request.scope),
                details={"path": request.url.path, "required": minimum.value},
            )
            raise PermissionDeniedError("Your role does not allow this action.")
        return user

    return checker


async def enforce_login_rate_limit(request: Request) -> None:
    """Per-client throttle on login (IPv4 address or IPv6 /64), before any database work."""
    retry_after = request.app.state.login_limiter.check(get_rate_limit_key(request))
    if retry_after is not None:
        raise TooManyRequestsError("Too many login attempts.", retry_after=retry_after)


CSRF_HEADER = "x-requested-with"
CSRF_HEADER_VALUE = "soc-lite"


async def enforce_refresh_rate_limit(request: Request) -> None:
    retry_after = request.app.state.refresh_limiter.check(get_rate_limit_key(request))
    if retry_after is not None:
        raise TooManyRequestsError("Too many refresh attempts.", retry_after=retry_after)


async def require_trusted_login_origin(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> None:
    """Login CSRF guard: an ``Origin`` that is present must be on the CORS allow-list.

    Deliberately weaker than ``require_csrf_protection`` on one point: a MISSING ``Origin`` is
    accepted. Login is also the entry point for scripts and tools (curl, the collector's
    tests and labs, integrations) that send no ``Origin``; refresh and logout are
    cookie-authenticated browser calls and keep requiring it. A browser always sends ``Origin``
    on a cross-site POST, so a forged login from a web page is always judged; ``null``,
    malformed and unlisted values are all refused (the comparison is exact apart from case).
    Defence in depth with JSON-only parsing and the CORS preflight, which already stop it today.

    Runs after the rate limiter and before any credential check, so a refused request can
    never count as a failed password attempt or reach lockout.
    """
    origin = request.headers.get("origin")
    if origin is None or origin.lower() in settings.cors_allowed_origins:
        return
    await audit.record(
        AuditAction.AUTHZ_DENIED,
        AuditOutcome.DENIED,
        ip=get_client_ip(request),
        request_id=get_request_id(request.scope),
        details={"path": request.url.path, "reason": "origin_not_allowed"},
    )
    raise PermissionDeniedError("Cross-site request rejected.")


async def require_csrf_protection(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> None:
    """Guard for the two cookie-authenticated endpoints (refresh, logout).

    Layered with ``SameSite=Strict``: a custom header (which forces a CORS preflight that only
    allow-listed origins pass), an ``Origin`` that is on the allow-list, and no cross-site
    fetch metadata. Failures are audited as authorization denials.
    """
    origin = request.headers.get("origin")
    problem: str | None = None
    if request.headers.get(CSRF_HEADER) != CSRF_HEADER_VALUE:
        problem = "missing_csrf_header"
    elif origin is None or origin.lower() not in settings.cors_allowed_origins:
        problem = "origin_not_allowed"
    elif request.headers.get("sec-fetch-site", "").lower() == "cross-site":
        problem = "cross_site"
    if problem is not None:
        await audit.record(
            AuditAction.AUTHZ_DENIED,
            AuditOutcome.DENIED,
            ip=get_client_ip(request),
            request_id=get_request_id(request.scope),
            details={"path": request.url.path, "reason": problem},
        )
        raise PermissionDeniedError("Cross-site request rejected.")
