from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from pymongo.errors import PyMongoError

from app.common.ids import parse_object_id
from app.core.errors import ConflictError, NotFoundError
from app.db.client import Document
from app.modules.api_keys.repository import ApiKeysRepository
from app.modules.api_keys.schemas import ApiKeyCreate, ApiKeyCreated
from app.modules.api_keys.service import ApiKeysService
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.sources.repository import SourcesRepository
from app.modules.sources.schemas import (
    SourceCreate,
    SourceDetail,
    SourceList,
    SourceOut,
    SourceStatus,
    SourceUpdate,
)
from app.modules.users.schemas import UserRecord

_logger = structlog.get_logger(__name__)


class SourcesService:
    def __init__(
        self,
        sources: SourcesRepository,
        keys: ApiKeysRepository,
        key_service: ApiKeysService,
        audit: AuditService,
    ) -> None:
        self._sources = sources
        self._keys = keys
        self._key_service = key_service
        self._audit = audit

    async def _out(self, doc: dict[str, Any]) -> SourceOut:
        keys = await self._keys.list_for_source(parse_object_id(doc["id"]))
        now = datetime.now(UTC)
        active = sum(1 for k in keys if not k.revoked and not k.is_expired(now))
        return SourceOut(**doc, active_keys=active)

    async def _doc(self, source_id: str) -> dict[str, Any]:
        doc = await self._sources.get(parse_object_id(source_id))
        if doc is None:
            raise NotFoundError
        return doc

    async def create(
        self, data: SourceCreate, *, actor: UserRecord, ip: str | None, request_id: str | None
    ) -> SourceOut:
        doc = await self._sources.create(
            name=data.name,
            kind=data.kind.value,
            description=data.description,
            allowed_apps=data.allowed_apps,
            created_by=parse_object_id(actor.id),
        )
        await self._record(AuditAction.SOURCE_CREATE, actor, doc["id"], ip, request_id,
                           {"name": data.name, "kind": data.kind.value})  # fmt: skip
        return await self._out(doc)

    async def list_sources(self) -> SourceList:
        return SourceList(items=[await self._out(d) for d in await self._sources.list_all()])

    async def get(self, source_id: str) -> SourceDetail:
        doc = await self._doc(source_id)
        out = await self._out(doc)
        keys = await self._keys.list_for_source(parse_object_id(source_id))
        return SourceDetail(**out.model_dump(), keys=[k.public() for k in keys])

    async def update(
        self,
        source_id: str,
        data: SourceUpdate,
        *,
        actor: UserRecord,
        ip: str | None,
        request_id: str | None,
    ) -> SourceOut:
        changes: Document = {}
        if data.description is not None:
            changes["description"] = data.description
        if data.status is not None:
            changes["status"] = data.status.value
        if data.allowed_apps is not None:
            changes["allowed_apps"] = data.allowed_apps
        doc = await self._doc(source_id)
        if changes:
            updated = await self._sources.update(parse_object_id(source_id), changes)
            if updated is None:
                raise NotFoundError
            doc = updated
            await self._record(AuditAction.SOURCE_UPDATE, actor, source_id, ip, request_id,
                               {"fields": sorted(changes)})  # fmt: skip
        return await self._out(doc)

    async def create_key(
        self,
        source_id: str,
        name: str,
        *,
        actor: UserRecord,
        ip: str | None,
        request_id: str | None,
    ) -> ApiKeyCreated:
        doc = await self._doc(source_id)
        if doc["status"] != SourceStatus.ACTIVE.value:
            raise ConflictError("Cannot issue a key for a disabled source.")
        created = await self._key_service.create(
            ApiKeyCreate(name=name),
            actor=actor,
            ip=ip,
            request_id=request_id,
            source_id=parse_object_id(source_id),
        )
        await self._record(AuditAction.SOURCE_KEY_CREATE, actor, source_id, ip, request_id,
                           {"credential_id": created.id})  # fmt: skip
        return created

    async def rotate_key(
        self,
        source_id: str,
        key_id: str,
        grace_hours: int,
        *,
        actor: UserRecord,
        ip: str | None,
        request_id: str | None,
    ) -> ApiKeyCreated:
        """Issue a replacement and put the old key on a bounded grace period.

        Both keys work during the overlap so the sender can switch without downtime; the old
        one stops working at ``expires_at`` (immediately if ``grace_hours`` is 0). Revoke it
        sooner with ``DELETE /api-keys/{id}``.
        """
        doc = await self._doc(source_id)
        if doc["status"] != SourceStatus.ACTIVE.value:
            raise ConflictError("Cannot rotate keys of a disabled source.")
        old = await self._keys.get(parse_object_id(key_id))
        if old is None or old.source_id != source_id:
            raise NotFoundError
        if old.revoked or old.is_expired(datetime.now(UTC)):
            raise ConflictError("That key is already revoked or expired.")
        new = await self._key_service.create(
            ApiKeyCreate(name=f"{old.name[:70]} rotated", scopes=old.scopes),
            actor=actor,
            ip=ip,
            request_id=request_id,
            source_id=parse_object_id(source_id),
        )
        deadline = datetime.now(UTC) + timedelta(hours=grace_hours)
        try:
            await self._keys.set_expiry(parse_object_id(key_id), deadline)
        except PyMongoError:
            _logger.error("source.rotate_expiry_failed", exc_info=True)
            raise
        await self._record(AuditAction.SOURCE_KEY_ROTATE, actor, source_id, ip, request_id,
                           {"previous_credential_id": key_id,
                            "replacement_credential_id": new.id,
                            "grace_hours": grace_hours})  # fmt: skip
        return new

    async def _record(
        self,
        action: AuditAction,
        actor: UserRecord,
        source_id: str,
        ip: str | None,
        request_id: str | None,
        details: dict[str, Any],
    ) -> None:
        await self._audit.record(
            action,
            AuditOutcome.SUCCESS,
            actor_id=actor.id,
            actor_role=actor.role.value,
            target_type="source",
            target_id=source_id,
            ip=ip,
            request_id=request_id,
            details=details,
        )
