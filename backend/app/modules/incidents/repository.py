"""``incidents`` (and its reference counter) collection access. Typed values only."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from bson import ObjectId
from pymongo import ASCENDING, DESCENDING, ReturnDocument
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.indexes import COUNTERS, INCIDENTS
from app.modules.events.schemas import Severity
from app.modules.incidents.schemas import IncidentStatus, Priority


@dataclass(frozen=True, slots=True)
class IncidentFilter:
    statuses: tuple[IncidentStatus, ...] = ()
    severities: tuple[Severity, ...] = ()
    priorities: tuple[Priority, ...] = ()
    assignee_id: str | None = None
    unassigned: bool = False
    origin: str | None = None  # 'auto' or 'manual'
    start: datetime | None = None  # created_at, inclusive
    end: datetime | None = None  # created_at, exclusive


def build_incident_query(flt: IncidentFilter) -> dict[str, Any]:
    query: dict[str, Any] = {}
    if flt.statuses:
        query["status"] = {"$in": [s.value for s in flt.statuses]}
    if flt.severities:
        query["severity_rank"] = {"$in": [s.rank for s in flt.severities]}
    if flt.priorities:
        query["priority"] = {"$in": [p.value for p in flt.priorities]}
    if flt.unassigned:
        query["assignee_id"] = None
    elif flt.assignee_id is not None:
        query["assignee_id"] = flt.assignee_id
    if flt.origin == "auto":
        query["origin"] = "auto"
    elif flt.origin == "manual":
        query["origin"] = {"$ne": "auto"}
    window: dict[str, datetime] = {}
    if flt.start is not None:
        window["$gte"] = flt.start
    if flt.end is not None:
        window["$lt"] = flt.end
    if window:
        query["created_at"] = window
    return query


class IncidentsRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[INCIDENTS]
        self._counters = database[COUNTERS]

    async def next_sequence(self) -> int:
        """Atomic, monotonic reference numbers (gaps are possible after a failed create)."""
        doc = await self._counters.find_one_and_update(
            {"_id": "incident"},
            {"$inc": {"seq": 1}},
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
        assert doc is not None  # noqa: S101
        seq = doc["seq"]
        assert isinstance(seq, int)  # noqa: S101
        return seq

    async def insert(self, document: Document) -> ObjectId:
        result = await self._collection.insert_one(document)
        inserted = result.inserted_id
        assert isinstance(inserted, ObjectId)  # noqa: S101
        return inserted

    async def correlation_candidates(self, since: datetime, limit: int) -> list[Document]:
        """Automatic incidents (any status) that saw an alert at or after ``since``."""
        cursor = (
            self._collection.find({"origin": "auto", "last_alert_at": {"$gte": since}})
            .sort("last_alert_at", DESCENDING)
            .limit(limit)
        )
        return [d async for d in cursor]

    async def set_aggregates(
        self, incident_id: ObjectId, changes: Document, *, expected_auto_severity: str | None
    ) -> None:
        """Refresh derived fields. Severity moves only while it is still what the correlator
        last set (an analyst's edit is never overwritten); entity and time fields always."""
        severity_part = {
            k: changes.pop(k)
            for k in ("severity", "severity_rank", "auto_severity")
            if k in changes
        }
        await self._collection.update_one(
            {"_id": incident_id, "status": {"$ne": IncidentStatus.CLOSED.value}}, {"$set": changes}
        )
        if severity_part:
            await self._collection.update_one(
                {
                    "_id": incident_id,
                    "status": {"$ne": IncidentStatus.CLOSED.value},
                    "severity": expected_auto_severity,
                },
                {"$set": severity_part},
            )

    async def delete(self, incident_id: ObjectId) -> None:
        await self._collection.delete_one({"_id": incident_id})

    async def get(self, incident_id: ObjectId) -> Document | None:
        return await self._collection.find_one({"_id": incident_id})

    async def update_if_status(
        self, incident_id: ObjectId, expected: IncidentStatus, changes: Document
    ) -> bool:
        """Compare-and-set on status so concurrent analysts cannot overwrite each other."""
        result = await self._collection.update_one(
            {"_id": incident_id, "status": expected.value}, {"$set": changes}
        )
        return result.matched_count == 1

    async def update_unless_closed(
        self, incident_id: ObjectId, expected: Document, changes: Document
    ) -> bool:
        """Compare-and-set: apply ``changes`` only while the incident is not closed AND every
        field in ``expected`` still has the value the caller read. False otherwise."""
        result = await self._collection.update_one(
            {"_id": incident_id, "status": {"$ne": IncidentStatus.CLOSED.value}, **expected},
            {"$set": changes},
        )
        return result.matched_count == 1

    async def touch_unless_closed(self, incident_id: ObjectId, now: datetime) -> bool:
        """Atomic "still open" check that also bumps ``updated_at``.

        Used right after a write to a related collection: False means the incident closed in
        the meantime and the caller must undo what it just wrote.
        """
        result = await self._collection.update_one(
            {"_id": incident_id, "status": {"$ne": IncidentStatus.CLOSED.value}},
            {"$set": {"updated_at": now}},
        )
        return result.matched_count == 1

    async def find_page(
        self,
        flt: IncidentFilter,
        *,
        limit: int,
        ascending: bool,
        after: tuple[datetime, ObjectId] | None,
    ) -> list[Document]:
        query = build_incident_query(flt)
        if after is not None:
            ts, oid = after
            op = "$gt" if ascending else "$lt"
            keyset = {"$or": [{"created_at": {op: ts}}, {"created_at": ts, "_id": {op: oid}}]}
            query = {"$and": [query, keyset]} if query else keyset
        direction = ASCENDING if ascending else DESCENDING
        cursor = self._collection.find(query).sort([("created_at", direction), ("_id", direction)])
        return [doc async for doc in cursor.limit(limit)]
