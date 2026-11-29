"""Authentication and role-based authorization dependencies.

``require_role`` is the single way routes declare who may call them. The user (and thus role
and active flag) is re-read from the database on every request, so deactivation or demotion
takes effect immediately rather than when the access token expires.
"""

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import Settings
from app.core.deps import get_app_settings, get_client_ip
from app.core.errors import PermissionDeniedError, TooManyRequestsError, UnauthorizedError
from app.core.request_id import get_request_id
from app.core.security import decode_access_token
from app.modules.audit.deps import get_audit_service
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.auth.service import AuthService
from app.modules.users.deps import get_users_service
from app.modules.users.schemas import Role, UserRecord
from app.modules.users.service import UsersService

_bearer = HTTPBearer(auto_error=False)


def get_auth_service(
    settings: Annotated[Settings, Depends(get_app_settings)],
    users: Annotated[UsersService, Depends(get_users_service)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> AuthService:
    return AuthService(settings, users, audit)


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
    """Per-client-IP throttle on login. Runs before any database or hashing work."""
    ip = get_client_ip(request)
    retry_after = request.app.state.login_limiter.check(ip)
    if retry_after is not None:
        raise TooManyRequestsError("Too many login attempts.", retry_after=retry_after)
