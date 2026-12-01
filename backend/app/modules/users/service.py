import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from app.common.ids import parse_object_id
from app.core.errors import ConflictError, NotFoundError, ValidationFailedError
from app.core.security import hash_password_async, validate_password_policy
from app.db.client import Document
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.users.repository import UsersRepository
from app.modules.users.schemas import Role, UserCreate, UserRecord, UserUpdate


class SessionRevoker(Protocol):
    async def revoke_all_for_user(self, user_id: str, reason: str) -> int: ...


class UsersService:
    def __init__(
        self,
        repository: UsersRepository,
        audit: AuditService,
        admin_lock: asyncio.Lock | None = None,
        *,
        sessions: SessionRevoker | None = None,
    ) -> None:
        self._repository = repository
        self._sessions = sessions
        self._audit = audit
        # Serializes guard+update so concurrent requests in this process can't race past the
        # last-admin check. Other processes are covered by the post-update verification.
        self._admin_lock = admin_lock or asyncio.Lock()

    async def create_user(
        self, data: UserCreate, *, actor: UserRecord | None, ip: str | None, request_id: str | None
    ) -> UserRecord:
        try:
            validate_password_policy(data.password, username=data.username)
        except ValueError as exc:
            raise ValidationFailedError(str(exc)) from None
        user = await self._repository.create(
            email=str(data.email),
            username=data.username,
            password_hash=await hash_password_async(data.password),
            role=data.role,
        )
        await self._audit.record(
            AuditAction.USER_CREATE if actor else AuditAction.SYSTEM_BOOTSTRAP_ADMIN,
            AuditOutcome.SUCCESS,
            actor_id=actor.id if actor else None,
            actor_role=actor.role.value if actor else None,
            target_type="user",
            target_id=user.id,
            ip=ip,
            request_id=request_id,
            details={"role": user.role.value, "username": user.username},
        )
        return user

    async def get_user(self, user_id: str) -> UserRecord:
        user = await self._repository.get_by_id(parse_object_id(user_id))
        if user is None:
            raise NotFoundError
        return user

    async def get_active_user(self, user_id: str) -> UserRecord | None:
        """For token validation: None when missing, malformed or deactivated."""
        try:
            user = await self._repository.get_by_id(parse_object_id(user_id))
        except NotFoundError:
            return None
        return user if user and user.is_active else None

    async def list_assignable(self) -> list[UserRecord]:
        return await self._repository.list_assignable()

    async def get_assignable(self, user_id: str) -> UserRecord:
        """The user a case may be assigned to; anything else is a validation error."""
        user = await self.get_active_user(user_id)
        if user is None or not user.role.satisfies(Role.ANALYST):
            raise ValidationFailedError("Assignee must be an active analyst or admin.")
        return user

    async def list_users(self) -> list[UserRecord]:
        return await self._repository.list_all()

    async def update_user(
        self,
        user_id: str,
        data: UserUpdate,
        *,
        actor: UserRecord,
        ip: str | None,
        request_id: str | None,
    ) -> UserRecord:
        target = await self.get_user(user_id)
        changes: Document = {}
        events: list[tuple[AuditAction, dict[str, Any]]] = []

        if data.email is not None and str(data.email) != target.email:
            changes["email"] = str(data.email)
            events.append(
                (AuditAction.USER_EMAIL_CHANGE, {"from": target.email, "to": str(data.email)})
            )
        if data.role is not None and data.role != target.role:
            changes["role"] = data.role.value
            events.append(
                (AuditAction.USER_ROLE_CHANGE, {"from": target.role.value, "to": data.role.value})
            )
        if data.is_active is not None and data.is_active != target.is_active:
            changes["is_active"] = data.is_active
            # Either direction invalidates tokens issued before now: a deactivated-then-
            # reactivated account must not resurrect old tokens.
            changes["tokens_valid_from"] = datetime.now(UTC)
            events.append(
                (
                    AuditAction.USER_DEACTIVATE
                    if not data.is_active
                    else AuditAction.USER_REACTIVATE,
                    {},
                )
            )
        if data.password is not None:
            try:
                validate_password_policy(data.password, username=target.username)
            except ValueError as exc:
                raise ValidationFailedError(str(exc)) from None
            changes["password_hash"] = await hash_password_async(data.password)
            changes["tokens_valid_from"] = datetime.now(UTC)
            changes["failed_login_count"] = 0
            changes["locked_until"] = None
            events.append((AuditAction.USER_PASSWORD_CHANGE, {}))

        async with self._admin_lock:
            # Guard rails: an admin cannot lock themselves out or remove the last administrator.
            if target.id == actor.id and (
                ("role" in changes and target.role is Role.ADMIN)
                or changes.get("is_active") is False
            ):
                raise ConflictError("You cannot demote or deactivate your own account.")
            # Only a change to an *active* admin can reduce the number of active admins.
            removes_admin = (
                target.role is Role.ADMIN
                and target.is_active
                and (
                    changes.get("role") not in (None, Role.ADMIN.value)
                    or changes.get("is_active") is False
                )
            )
            if removes_admin and await self._repository.count_active_admins() <= 1:
                raise ConflictError("At least one active administrator must remain.")

            if not changes:
                return target
            object_id = parse_object_id(user_id)
            updated = await self._repository.update(object_id, changes)
            if updated is None:
                raise NotFoundError
            if removes_admin and await self._repository.count_active_admins() == 0:
                # Lost a race with a concurrent demotion/deactivation: undo this change so the
                # system never ends up without an administrator (fails safe, may reject both).
                await self._repository.update(
                    object_id, {"role": target.role.value, "is_active": target.is_active}
                )
                raise ConflictError("At least one active administrator must remain.")
        revoke_reason = (
            "password_change" if "password_hash" in changes
            else "deactivation" if changes.get("is_active") is False
            else "role_change" if "role" in changes
            else None
        )  # fmt: skip
        if revoke_reason is None and "is_active" in changes:
            revoke_reason = "reactivation"
        if revoke_reason is not None:
            await self._revoke_sessions(target.id, revoke_reason, actor, ip, request_id)
        for action, details in events or [(AuditAction.USER_UPDATE, {})]:
            await self._audit.record(
                action,
                AuditOutcome.SUCCESS,
                actor_id=actor.id,
                actor_role=actor.role.value,
                target_type="user",
                target_id=target.id,
                ip=ip,
                request_id=request_id,
                details=details,
            )
        return updated

    async def _revoke_sessions(
        self,
        user_id: str,
        reason: str,
        actor: UserRecord | None,
        ip: str | None,
        request_id: str | None,
    ) -> None:
        """Kill every refresh-token family of the user. Audited with the count only."""
        if self._sessions is None:
            return
        count = await self._sessions.revoke_all_for_user(user_id, reason)
        await self._audit.record(
            AuditAction.SESSIONS_REVOKED,
            AuditOutcome.SUCCESS,
            actor_id=actor.id if actor else None,
            actor_role=actor.role.value if actor else None,
            target_type="user",
            target_id=user_id,
            ip=ip,
            request_id=request_id,
            details={"reason": reason, "families": count},
        )

    async def recover_admin_password(self, username: str, password: str) -> UserRecord:
        """Operator recovery (CLI only): set a new password on an existing active admin.

        Authorization is shell access to the deployment. Anything that is not an active
        administrator is refused with one generic error and audited as ``denied``.
        """
        normalized = username.strip().lower()
        user = await self._repository.get_by_username(normalized)
        if user is None or user.role is not Role.ADMIN or not user.is_active:
            await self._audit_recovery(AuditOutcome.DENIED, user, normalized)
            raise NotFoundError("No active administrator with that username.")
        try:
            validate_password_policy(password, username=user.username)
        except ValueError as exc:
            raise ValidationFailedError(str(exc)) from None
        updated = await self._repository.reset_admin_password(
            parse_object_id(user.id),
            password_hash=await hash_password_async(password),
            now=datetime.now(UTC),
        )
        if updated is None:  # demoted/deactivated between lookup and write
            await self._audit_recovery(AuditOutcome.DENIED, user, normalized)
            raise NotFoundError("No active administrator with that username.")
        await self._revoke_sessions(updated.id, "password_recovery", None, None, None)
        await self._audit_recovery(AuditOutcome.SUCCESS, updated, normalized)
        return updated

    async def _audit_recovery(
        self, outcome: AuditOutcome, user: UserRecord | None, username: str
    ) -> None:
        await self._audit.record(
            AuditAction.SYSTEM_ADMIN_PASSWORD_RECOVERY,
            outcome,
            target_type="user",
            target_id=user.id if user else None,
            details={"username": username, "via": "cli"},
        )

    async def find_by_username(self, username: str) -> UserRecord | None:
        return await self._repository.get_by_username(username.strip().lower())

    async def register_failed_login(
        self, user: UserRecord, *, lock_after: int, lock_minutes: int
    ) -> bool:
        """Count a failed login; True when this failure locked the account."""
        return await self._repository.register_failed_login(
            parse_object_id(user.id),
            lock_after=lock_after,
            lock_until=datetime.now(UTC) + timedelta(minutes=lock_minutes),
        )

    async def register_successful_login(self, user: UserRecord) -> None:
        await self._repository.register_successful_login(parse_object_id(user.id))
