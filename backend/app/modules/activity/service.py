from datetime import datetime
from typing import Any

from bson import ObjectId

from app.common.pagination import decode_cursor, encode_cursor
from app.db.client import Document
from app.modules.activity.repository import ActivityRepository
from app.modules.activity.schemas import ActivityKind, ActivityOut, ActivityPage, TargetType
from app.modules.users.schemas import UserRecord


class ActivityService:
    def __init__(self, repository: ActivityRepository) -> None:
        self._repository = repository

    async def record(
        self,
        target_type: TargetType,
        target_id: ObjectId,
        kind: ActivityKind,
        actor: UserRecord,
        *,
        text: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> ActivityOut:
        stored = await self._repository.insert(
            {
                "target_type": target_type.value,
                "target_id": target_id,
                "kind": kind.value,
                "actor_id": actor.id,
                "actor_username": actor.username,
                "actor_role": actor.role.value,
                "text": text,
                "data": data or {},
            }
        )
        return _out(stored)

    async def record_system(
        self,
        target_type: TargetType,
        target_id: ObjectId,
        kind: ActivityKind,
        *,
        text: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> ActivityOut:
        """History written by SOC-Lite itself (automatic grouping), never attributed to a user."""
        stored = await self._repository.insert(
            {
                "target_type": target_type.value,
                "target_id": target_id,
                "kind": kind.value,
                "actor_id": "system",
                "actor_username": "system",
                "actor_role": "system",
                "text": text,
                "data": data or {},
            }
        )
        return _out(stored)

    async def discard(self, entry_id: str) -> None:
        await self._repository.discard(ObjectId(entry_id))

    async def list(
        self, target_type: TargetType, target_id: ObjectId, *, limit: int, cursor: str | None
    ) -> ActivityPage:
        after = decode_cursor(cursor, ascending=False) if cursor else None
        docs = await self._repository.find_page(
            target_type, target_id, limit=limit + 1, after=after
        )
        page, has_more = docs[:limit], len(docs) > limit
        next_cursor = None
        if has_more and page:
            last = page[-1]
            oid, ts = last["_id"], last["ts"]
            assert isinstance(oid, ObjectId)  # noqa: S101
            assert isinstance(ts, datetime)  # noqa: S101
            next_cursor = encode_cursor(ts, oid, ascending=False)
        return ActivityPage(items=[_out(d) for d in page], next_cursor=next_cursor)


def _out(doc: Document) -> ActivityOut:
    return ActivityOut.model_validate(
        {
            "id": str(doc["_id"]),
            "kind": doc.get("kind"),
            "actor_id": doc.get("actor_id"),
            "actor_username": doc.get("actor_username"),
            "ts": doc.get("ts"),
            "text": doc.get("text"),
            "data": doc.get("data") or {},
        }
    )
