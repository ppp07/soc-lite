from datetime import UTC, datetime
from typing import Any

from bson import ObjectId
from pymongo import ASCENDING
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError

from app.core.errors import ConflictError
from app.db.client import Document
from app.db.indexes import SOURCES

_STAT_FIELDS = ("batches", "accepted", "duplicates", "rejected", "failed", "rate_limited")


def _aware(value: object) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def normalize(doc: Document) -> dict[str, Any]:
    raw_stats = doc.get("stats")
    stats: dict[str, Any] = raw_stats if isinstance(raw_stats, dict) else {}
    return {
        "id": str(doc["_id"]),
        "name": doc["name"],
        "kind": doc["kind"],
        "description": doc.get("description", ""),
        "status": doc["status"],
        "allowed_apps": list(doc.get("allowed_apps") or []),  # type: ignore[call-overload]
        "created_by": str(doc["created_by"]),
        "created_at": _aware(doc["created_at"]),
        "updated_at": _aware(doc["updated_at"]),
        "last_seen_at": _aware(doc.get("last_seen_at")),
        "last_error_at": _aware(doc.get("last_error_at")),
        "last_error": doc.get("last_error"),
        "stats": {f: int(stats.get(f, 0)) for f in _STAT_FIELDS},
    }


class SourcesRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[SOURCES]

    async def create(
        self,
        *,
        name: str,
        kind: str,
        description: str,
        allowed_apps: list[str],
        created_by: ObjectId,
    ) -> dict[str, Any]:
        now = datetime.now(UTC)
        doc: Document = {
            "name": name,
            "kind": kind,
            "description": description,
            "status": "active",
            "allowed_apps": allowed_apps,
            "created_by": created_by,
            "created_at": now,
            "updated_at": now,
            "last_seen_at": None,
            "last_error_at": None,
            "last_error": None,
            "stats": dict.fromkeys(_STAT_FIELDS, 0),
        }
        try:
            result = await self._collection.insert_one(doc)
        except DuplicateKeyError:
            raise ConflictError("A source with that name already exists.") from None
        doc["_id"] = result.inserted_id
        return normalize(doc)

    async def get(self, source_id: ObjectId) -> dict[str, Any] | None:
        doc = await self._collection.find_one({"_id": source_id})
        return normalize(doc) if doc else None

    async def list_all(self, limit: int = 500) -> list[dict[str, Any]]:
        cursor = self._collection.find({}).sort("name", ASCENDING).limit(limit)
        return [normalize(d) async for d in cursor]

    async def update(self, source_id: ObjectId, changes: Document) -> dict[str, Any] | None:
        doc = await self._collection.find_one_and_update(
            {"_id": source_id},
            {"$set": {**changes, "updated_at": datetime.now(UTC)}},
            return_document=True,
        )
        return normalize(doc) if doc else None

    async def record_batch(
        self,
        source_id: ObjectId,
        *,
        accepted: int = 0,
        duplicates: int = 0,
        rejected: int = 0,
        failed: int = 0,
        rate_limited: bool = False,
    ) -> None:
        """Atomic counters + last-seen. Counts and codes only: never event content."""
        now = datetime.now(UTC)
        error = (
            "storage_error" if failed else "rate_limited" if rate_limited
            else "rejected_events" if rejected else None
        )  # fmt: skip
        update: Document = {
            "$inc": {
                "stats.batches": 0 if rate_limited else 1,
                "stats.accepted": accepted,
                "stats.duplicates": duplicates,
                "stats.rejected": rejected,
                "stats.failed": failed,
                "stats.rate_limited": 1 if rate_limited else 0,
            },
            "$set": {"last_seen_at": now},
        }
        if error is not None:
            update["$set"] = {"last_seen_at": now, "last_error_at": now, "last_error": error}
        await self._collection.update_one({"_id": source_id}, update)
