"""``activity`` collection: insert and keyset reads, nothing that edits or deletes history."""

from datetime import UTC, datetime

from bson import ObjectId
from pymongo import DESCENDING
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.indexes import ACTIVITY
from app.modules.activity.schemas import TargetType


class ActivityRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[ACTIVITY]

    async def insert(self, entry: Document) -> Document:
        doc = {**entry, "ts": datetime.now(UTC)}
        result = await self._collection.insert_one(doc)
        return {**doc, "_id": result.inserted_id}

    async def find_page(
        self,
        target_type: TargetType,
        target_id: ObjectId,
        *,
        limit: int,
        after: tuple[datetime, ObjectId] | None,
    ) -> list[Document]:
        query: Document = {"target_type": target_type.value, "target_id": target_id}
        if after is not None:
            ts, oid = after
            keyset = {"$or": [{"ts": {"$lt": ts}}, {"ts": ts, "_id": {"$lt": oid}}]}
            query = {"$and": [query, keyset]}
        cursor = self._collection.find(query).sort([("ts", DESCENDING), ("_id", DESCENDING)])
        return [doc async for doc in cursor.limit(limit)]

    async def discard(self, entry_id: ObjectId) -> None:
        """Compensation only: remove the entry this request just wrote when the follow-up
        guard failed. No endpoint exposes it; history is otherwise append-only."""
        await self._collection.delete_one({"_id": entry_id})
