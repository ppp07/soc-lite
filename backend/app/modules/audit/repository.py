"""Audit storage: append-only for writes, keyset-paginated reads.

``insert`` is the only mutation this class has: there is deliberately no update or delete method
(a test asserts it). Reads are assembled exclusively from typed, pattern-validated values; no
user-supplied dict or regular expression ever reaches a filter.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from bson import ObjectId
from pymongo import ASCENDING, DESCENDING
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.indexes import AUDIT_LOGS


@dataclass(frozen=True, slots=True)
class AuditFilter:
    actor_id: str | None = None
    action: str | None = None
    outcome: str | None = None
    target_type: str | None = None
    target_id: str | None = None
    ip: str | None = None
    request_id: str | None = None
    start: datetime | None = None  # inclusive
    end: datetime | None = None  # exclusive


def build_query(flt: AuditFilter) -> dict[str, Any]:
    query: dict[str, Any] = {}
    for field, value in (
        ("actor_id", flt.actor_id),
        ("action", flt.action),
        ("outcome", flt.outcome),
        ("target_type", flt.target_type),
        ("target_id", flt.target_id),
        ("ip", flt.ip),
        ("request_id", flt.request_id),
    ):
        if value is not None:
            query[field] = value
    window: dict[str, datetime] = {}
    if flt.start is not None:
        window["$gte"] = flt.start
    if flt.end is not None:
        window["$lt"] = flt.end
    if window:
        query["ts"] = window
    return query


class AuditRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[AUDIT_LOGS]

    async def insert(self, record: Document) -> None:
        await self._collection.insert_one({**record, "ts": datetime.now(UTC)})

    async def find_page(
        self,
        flt: AuditFilter,
        *,
        limit: int,
        ascending: bool,
        after: tuple[datetime, ObjectId] | None,
    ) -> list[Document]:
        query = build_query(flt)
        if after is not None:
            ts, oid = after
            op = "$gt" if ascending else "$lt"
            keyset = {"$or": [{"ts": {op: ts}}, {"ts": ts, "_id": {op: oid}}]}
            query = {"$and": [query, keyset]} if query else keyset
        direction = ASCENDING if ascending else DESCENDING
        cursor = self._collection.find(query).sort([("ts", direction), ("_id", direction)])
        return [doc async for doc in cursor.limit(limit)]
