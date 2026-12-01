"""Refresh-token lifecycle: issue, rotate (with reuse detection), revoke.

Security properties (ADR-0011):
- tokens are opaque 256-bit values; only their SHA-256 is stored;
- every use rotates the token; the family's absolute expiry never extends;
- presenting an already-used token after the grace window revokes the whole family;
- inside the grace window it is treated as a concurrent request: refused, nothing revoked.
"""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from bson import ObjectId

from app.core.config import Settings
from app.modules.auth.refresh_repository import RefreshTokensRepository, StoredToken
from app.modules.users.schemas import UserRecord

RefreshFailure = Literal["missing", "invalid", "expired", "reuse", "concurrent", "user", "revoked"]
_USER_AGENT_MAX = 200


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class IssuedToken:
    raw: str
    max_age_seconds: int


@dataclass(frozen=True, slots=True)
class RotationResult:
    token: IssuedToken | None
    failure: RefreshFailure | None
    user_id: str | None = None
    family_id: str | None = None
    previous: StoredToken | None = None


class RefreshService:
    def __init__(self, settings: Settings, repository: RefreshTokensRepository) -> None:
        self._settings = settings
        self._repo = repository

    def _idle(self) -> timedelta:
        return timedelta(hours=self._settings.refresh_idle_hours)

    async def _issue(
        self,
        user_id: str,
        family_id: ObjectId,
        started: datetime,
        absolute: datetime,
        now: datetime,
        ip: str | None,
        user_agent: str | None,
    ) -> IssuedToken:
        idle_expires = min(now + self._idle(), absolute)
        raw = secrets.token_urlsafe(32)  # 256 bits
        await self._repo.insert(
            token_hash=hash_token(raw),
            family_id=family_id,
            user_id=user_id,
            family_started_at=started,
            idle_expires_at=idle_expires,
            absolute_expires_at=absolute,
            now=now,
            ip=ip,
            user_agent=(user_agent or "")[:_USER_AGENT_MAX] or None,
        )
        return IssuedToken(raw, max(int((idle_expires - now).total_seconds()), 1))

    async def start_family(
        self, user_id: str, *, ip: str | None, user_agent: str | None
    ) -> IssuedToken:
        now = datetime.now(UTC)
        absolute = now + timedelta(days=self._settings.refresh_absolute_days)
        return await self._issue(user_id, ObjectId(), now, absolute, now, ip, user_agent)

    async def rotate(
        self, raw: str, user: UserRecord | None, *, ip: str | None, user_agent: str | None
    ) -> RotationResult:
        """Validate and rotate. ``user`` is the freshly loaded owner (None if gone/inactive)."""
        now = datetime.now(UTC)
        digest = hash_token(raw)
        current = await self._repo.consume(digest, now)
        if current is None:
            return await self._classify_failure(digest, now)
        family = str(current.family_id)
        revoked_before = (
            user is not None
            and user.tokens_valid_from is not None
            and user.tokens_valid_from >= current.family_started_at
        )
        if user is None or str(user.id) != current.user_id or revoked_before:
            await self._repo.revoke_family(current.family_id, "user_state", now)
            return RotationResult(None, "user", current.user_id, family, current)
        token = await self._issue(
            current.user_id,
            current.family_id,
            current.family_started_at,
            current.absolute_expires_at,  # fixed for the family's whole life
            now,
            ip,
            user_agent,
        )
        return RotationResult(token, None, current.user_id, family, current)

    async def _classify_failure(self, digest: str, now: datetime) -> RotationResult:
        stored = await self._repo.find(digest)
        if stored is None:
            return RotationResult(None, "invalid")
        family = str(stored.family_id)
        if stored.revoked_at is not None:
            return RotationResult(None, "revoked", stored.user_id, family, stored)
        if stored.used_at is not None:
            grace = timedelta(seconds=self._settings.refresh_reuse_grace_seconds)
            if now - stored.used_at <= grace:
                return RotationResult(None, "concurrent", stored.user_id, family, stored)
            await self._repo.revoke_family(stored.family_id, "reuse_detected", now)
            return RotationResult(None, "reuse", stored.user_id, family, stored)
        return RotationResult(None, "expired", stored.user_id, family, stored)

    async def peek(self, raw: str) -> StoredToken | None:
        """Look up (without consuming) so the owner can be loaded before rotation."""
        return await self._repo.find(hash_token(raw))

    async def revoke_presented(self, raw: str) -> StoredToken | None:
        """Logout: revoke the family of the presented token, whatever its state."""
        stored = await self._repo.find(hash_token(raw))
        if stored is not None:
            await self._repo.revoke_family(stored.family_id, "logout", datetime.now(UTC))
        return stored
