from datetime import UTC, datetime

from bson import ObjectId
from pymongo import DESCENDING
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError

from app.db.client import Document
from app.db.indexes import API_KEYS
from app.modules.api_keys.schemas import ApiKeyRecord, Scope


def _to_record(doc: Document) -> ApiKeyRecord:
    return ApiKeyRecord.model_validate(
        {
            **doc,
            "id": str(doc["_id"]),
            "created_by": str(doc["created_by"]),
            "source_id": str(doc["source_id"]) if doc.get("source_id") else None,
        }
    )


class ApiKeysRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[API_KEYS]

    async def create(
        self,
        *,
        name: str,
        key_prefix: str,
        key_hash: str,
        scopes: list[Scope],
        created_by: ObjectId,
        source_id: ObjectId | None = None,
    ) -> ApiKeyRecord | None:
        """Returns None on the (astronomically unlikely) prefix collision so callers retry."""
        doc: Document = {
            "name": name,
            "key_prefix": key_prefix,
            "key_hash": key_hash,
            "scopes": [s.value for s in scopes],
            "created_by": created_by,
            "created_at": datetime.now(UTC),
            "last_used_at": None,
            "revoked": False,
            "source_id": source_id,
            "expires_at": None,
        }
        try:
            result = await self._collection.insert_one(doc)
        except DuplicateKeyError:
            return None
        doc["_id"] = result.inserted_id
        return _to_record(doc)

    async def get_by_prefix(self, prefix: str) -> ApiKeyRecord | None:
        doc = await self._collection.find_one({"key_prefix": prefix})
        return _to_record(doc) if doc else None

    async def list_all(self, limit: int = 500) -> list[ApiKeyRecord]:
        cursor = self._collection.find({}).sort("created_at", DESCENDING).limit(limit)
        return [_to_record(doc) async for doc in cursor]

    async def revoke(self, key_id: ObjectId) -> ApiKeyRecord | None:
        doc = await self._collection.find_one_and_update(
            {"_id": key_id}, {"$set": {"revoked": True}}, return_document=True
        )
        return _to_record(doc) if doc else None

    async def touch(self, key_id: ObjectId) -> None:
        await self._collection.update_one(
            {"_id": key_id}, {"$set": {"last_used_at": datetime.now(UTC)}}
        )

    async def get(self, key_id: ObjectId) -> ApiKeyRecord | None:
        doc = await self._collection.find_one({"_id": key_id})
        return _to_record(doc) if doc else None

    async def list_for_source(self, source_id: ObjectId, limit: int = 100) -> list[ApiKeyRecord]:
        cursor = (
            self._collection.find({"source_id": source_id})
            .sort("created_at", DESCENDING)
            .limit(limit)
        )
        return [_to_record(doc) async for doc in cursor]

    async def set_expiry(self, key_id: ObjectId, expires_at: datetime) -> ApiKeyRecord | None:
        """Only ever shortens: a key already due to expire sooner keeps its earlier deadline."""
        doc = await self._collection.find_one_and_update(
            {
                "_id": key_id,
                "revoked": False,
                "$or": [{"expires_at": None}, {"expires_at": {"$gt": expires_at}}],
            },
            {"$set": {"expires_at": expires_at}},
            return_document=True,
        )
        return _to_record(doc) if doc else None
