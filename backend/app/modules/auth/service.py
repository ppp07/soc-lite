from datetime import UTC, datetime

from app.core.config import Settings
from app.core.errors import UnauthorizedError
from app.core.security import create_access_token, verify_password_async
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.auth.schemas import TokenResponse
from app.modules.users.service import UsersService

_GENERIC_FAILURE = "Incorrect username or password."


class AuthService:
    def __init__(self, settings: Settings, users: UsersService, audit: AuditService) -> None:
        self._settings = settings
        self._users = users
        self._audit = audit

    async def login(
        self, username: str, password: str, *, ip: str | None, request_id: str | None
    ) -> TokenResponse:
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
        return TokenResponse(
            access_token=token.token,
            expires_in=self._settings.access_token_ttl_minutes * 60,
            user=usable.public(),
        )
