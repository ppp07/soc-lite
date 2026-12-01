"""API keys for machine-to-machine ingestion.

Format: ``soclite_<8-hex prefix>_<43-char secret>``. Only a SHA-256 of the full key is stored
(the key is 256 bits of randomness, so a fast hash is appropriate). The full key is shown once.
"""

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta

import structlog
from bson import ObjectId
from pymongo.errors import PyMongoError

from app.common.ids import parse_object_id
from app.core.errors import NotFoundError
from app.modules.api_keys.repository import ApiKeysRepository
from app.modules.api_keys.schemas import ApiKeyCreate, ApiKeyCreated, ApiKeyRecord, Scope
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.users.schemas import UserRecord

KEY_PREFIX_LABEL = "soclite"
_TOUCH_INTERVAL = timedelta(minutes=1)
_logger = structlog.get_logger(__name__)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def split_key(key: str) -> tuple[str, str] | None:
    """Return (prefix, key) if the string has the expected shape, else None."""
    parts = key.split("_")
    if len(parts) != 3 or parts[0] != KEY_PREFIX_LABEL or len(parts[1]) != 8:
        return None
    if len(key) > 128:
        return None
    return parts[1], key


class ApiKeysService:
    def __init__(self, repository: ApiKeysRepository, audit: AuditService) -> None:
        self._repository = repository
        self._audit = audit

    async def create(
        self,
        data: ApiKeyCreate,
        *,
        actor: UserRecord,
        ip: str | None,
        request_id: str | None,
        source_id: ObjectId | None = None,
    ) -> ApiKeyCreated:
        for _ in range(5):
            prefix = secrets.token_hex(4)
            key = f"{KEY_PREFIX_LABEL}_{prefix}_{secrets.token_urlsafe(32).replace('_', 'x')}"
            record = await self._repository.create(
                name=data.name,
                key_prefix=prefix,
                key_hash=hash_key(key),
                scopes=data.scopes,
                created_by=parse_object_id(actor.id),
                source_id=source_id,
            )
            if record is not None:
                break
        else:  # pragma: no cover - 5 consecutive 32-bit collisions
            msg = "could not allocate an API key prefix"
            raise RuntimeError(msg)
        await self._audit.record(
            AuditAction.APIKEY_CREATE,
            AuditOutcome.SUCCESS,
            actor_id=actor.id,
            actor_role=actor.role.value,
            target_type="api_key",
            target_id=record.id,
            ip=ip,
            request_id=request_id,
            details={
                "name": record.name,
                "scopes": [s.value for s in record.scopes],
                "source_id": str(source_id) if source_id else None,
            },
        )
        return ApiKeyCreated(**record.public().model_dump(), api_key=key)

    async def list_keys(self) -> list[ApiKeyRecord]:
        return await self._repository.list_all()

    async def revoke(
        self, key_id: str, *, actor: UserRecord, ip: str | None, request_id: str | None
    ) -> None:
        record = await self._repository.revoke(parse_object_id(key_id))
        if record is None:
            raise NotFoundError
        await self._audit.record(
            AuditAction.APIKEY_REVOKE,
            AuditOutcome.SUCCESS,
            actor_id=actor.id,
            actor_role=actor.role.value,
            target_type="api_key",
            target_id=record.id,
            ip=ip,
            request_id=request_id,
        )

    async def authenticate(self, presented: str, required: Scope) -> ApiKeyRecord | None:
        """Return the key record if ``presented`` is valid, active and has ``required``."""
        parsed = split_key(presented)
        if parsed is None:
            return None
        prefix, key = parsed
        record = await self._repository.get_by_prefix(prefix)
        # Compare against a fixed-length dummy when the prefix is unknown, so lookups of
        # existing and non-existing prefixes take comparable time.
        expected = record.key_hash if record else hash_key("soclite_00000000_unknown")
        matches = hmac.compare_digest(hash_key(key), expected)
        if record is None or not matches or record.revoked or required not in record.scopes:
            return None
        if record.is_expired(datetime.now(UTC)):
            return None  # a rotated-out key past its grace period
        # Throttled and best effort: a bookkeeping write must neither slow every ingest request
        # nor turn a transient database error into a failed (valid) authentication.
        last = record.last_used_at
        if last is None or datetime.now(UTC) - last > _TOUCH_INTERVAL:
            try:
                await self._repository.touch(parse_object_id(record.id))
            except PyMongoError:
                _logger.warning("apikey.touch_failed", exc_info=True)
        return record

    async def record_auth_failure(
        self, *, ip: str | None, request_id: str | None, reason: str | None = None
    ) -> None:
        await self._audit.record(
            AuditAction.APIKEY_AUTH_FAILURE,
            AuditOutcome.FAILURE,
            ip=ip,
            request_id=request_id,
            details={"reason": reason} if reason else None,
        )
