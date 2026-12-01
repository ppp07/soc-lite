from dataclasses import dataclass
from datetime import UTC, datetime

from app.core.config import Settings
from app.core.errors import ConflictError, UnauthorizedError
from app.core.security import create_access_token, verify_password_async
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.auth.refresh_service import IssuedToken, RefreshFailure, RefreshService
from app.modules.auth.schemas import TokenResponse
from app.modules.users.schemas import UserRecord
from app.modules.users.service import UsersService

_GENERIC_FAILURE = "Incorrect username or password."
_REFRESH_FAILURE = "Your session has expired. Please sign in again."
_CONCURRENT = "Another refresh is already in progress; retry with the current cookie."


class RefreshRejectedError(UnauthorizedError):
    """401 whose response must also clear the refresh cookie (the router does that).

    ``revoked_user_id`` is set when the rejection revoked a token family (reuse detected, or the
    owner is no longer valid), so the router can also end that user's live streams.
    """

    revoked_user_id: str | None = None


class RefreshConflictError(ConflictError):
    """Concurrent refresh: the cookie must NOT be cleared (the winner just set a new one)."""


@dataclass(frozen=True, slots=True)
class SessionTokens:
    response: TokenResponse
    refresh: IssuedToken


class AuthService:
    def __init__(
        self,
        settings: Settings,
        users: UsersService,
        audit: AuditService,
        refresh: RefreshService,
    ) -> None:
        self._settings = settings
        self._refresh = refresh
        self._users = users
        self._audit = audit

    async def login(
        self,
        username: str,
        password: str,
        *,
        ip: str | None,
        request_id: str | None,
        user_agent: str | None = None,
    ) -> SessionTokens:
        """Same response for unknown user, wrong password, locked or inactive account."""
        user = await self._users.find_by_username(username)
        now = datetime.now(UTC)
        locked = bool(user and user.locked_until and user.locked_until > now)
        usable = user if user and user.is_active and not locked else None

        # Always verify (against a dummy hash when unusable) so timing doesn't leak state.
        valid = await verify_password_async(password, usable.password_hash if usable else None)

        if user is None or usable is None or not valid:
            reason = "unknown_user" if user is None else "locked" if locked else "denied"
            if usable is not None:  # real, active, unlocked account with a wrong password
                reason = "bad_password"
                just_locked = await self._users.register_failed_login(
                    usable,
                    lock_after=self._settings.login_max_failures,
                    lock_minutes=self._settings.login_lockout_minutes,
                )
                if just_locked:
                    await self._audit.record(
                        AuditAction.LOCKOUT,
                        AuditOutcome.DENIED,
                        target_type="user",
                        target_id=usable.id,
                        ip=ip,
                        request_id=request_id,
                    )
            await self._audit.record(
                AuditAction.LOGIN_FAILURE,
                AuditOutcome.FAILURE,
                target_type="user",
                target_id=user.id if user else None,
                ip=ip,
                request_id=request_id,
                details={"reason": reason, "username": username[:64]},
            )
            raise UnauthorizedError(_GENERIC_FAILURE)

        await self._users.register_successful_login(usable)
        token = create_access_token(self._settings, user_id=usable.id, role=usable.role.value)
        await self._audit.record(
            AuditAction.LOGIN_SUCCESS,
            AuditOutcome.SUCCESS,
            actor_id=usable.id,
            actor_role=usable.role.value,
            ip=ip,
            request_id=request_id,
        )
        refresh = await self._refresh.start_family(usable.id, ip=ip, user_agent=user_agent)
        return SessionTokens(self._token_response(token.token, usable), refresh)

    def _token_response(self, access_token: str, user: UserRecord) -> TokenResponse:
        return TokenResponse(
            access_token=access_token,
            expires_in=self._settings.access_token_ttl_minutes * 60,
            user=user.public(),
        )

    async def refresh(
        self,
        raw: str | None,
        *,
        ip: str | None,
        request_id: str | None,
        user_agent: str | None,
    ) -> SessionTokens:
        if not raw:
            await self._refresh_audit(AuditAction.REFRESH_FAILURE, "missing", None, ip, request_id)
            raise RefreshRejectedError(_REFRESH_FAILURE)
        owner = await self._owner_of(raw)
        result = await self._refresh.rotate(raw, owner, ip=ip, user_agent=user_agent)
        if result.failure is not None or result.token is None or owner is None:
            await self._audit_refresh_failure(
                result.failure or "invalid", result.user_id, ip, request_id
            )
            if result.failure == "concurrent":
                raise RefreshConflictError(_CONCURRENT)
            rejected = RefreshRejectedError(_REFRESH_FAILURE)
            if result.failure in {"reuse", "user"}:
                rejected.revoked_user_id = result.user_id
            raise rejected
        access = create_access_token(self._settings, user_id=owner.id, role=owner.role.value)
        await self._refresh_audit(
            AuditAction.REFRESH_SUCCESS, None, owner, ip, request_id, family=result.family_id
        )
        return SessionTokens(self._token_response(access.token, owner), result.token)

    async def _owner_of(self, raw: str) -> UserRecord | None:
        """The active user a presented token belongs to (None if unknown/inactive)."""
        stored = await self._refresh.peek(raw)
        if stored is None:
            return None
        return await self._users.get_active_user(stored.user_id)

    async def logout(
        self, raw: str | None, *, ip: str | None, request_id: str | None
    ) -> str | None:
        """Idempotent: revoke the presented token's family if there is one. Returns the user id."""
        stored = await self._refresh.revoke_presented(raw) if raw else None
        await self._audit.record(
            AuditAction.LOGOUT,
            AuditOutcome.SUCCESS,
            actor_id=stored.user_id if stored else None,
            target_type="user",
            target_id=stored.user_id if stored else None,
            ip=ip,
            request_id=request_id,
            details={"had_session": stored is not None},
        )
        return stored.user_id if stored else None

    async def _audit_refresh_failure(
        self, failure: RefreshFailure, user_id: str | None, ip: str | None, request_id: str | None
    ) -> None:
        action = (
            AuditAction.REFRESH_REUSE_DETECTED
            if failure == "reuse"
            else AuditAction.REFRESH_FAILURE
        )
        outcome = AuditOutcome.DENIED if failure == "reuse" else AuditOutcome.FAILURE
        await self._audit.record(
            action,
            outcome,
            actor_id=user_id,
            target_type="user",
            target_id=user_id,
            ip=ip,
            request_id=request_id,
            details={"reason": failure},
        )

    async def _refresh_audit(
        self,
        action: AuditAction,
        reason: str | None,
        user: UserRecord | None,
        ip: str | None,
        request_id: str | None,
        *,
        family: str | None = None,
    ) -> None:
        details: dict[str, str] = {}
        if reason:
            details["reason"] = reason
        if family:
            details["family"] = family
        await self._audit.record(
            action,
            AuditOutcome.FAILURE if reason else AuditOutcome.SUCCESS,
            actor_id=user.id if user else None,
            actor_role=user.role.value if user else None,
            target_type="user",
            target_id=user.id if user else None,
            ip=ip,
            request_id=request_id,
            details=details,
        )
