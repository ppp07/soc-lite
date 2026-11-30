"""``incident_alerts``: the alert<->incident relation, one document per link.

Kept free of detection/incident imports so both modules can use it. The unique index on
``alert_id`` makes duplicate relationships impossible at the database level (ADR-0010).
"""

from datetime import UTC, datetime

from bson import ObjectId
from pymongo import ASCENDING
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import BulkWriteError, DuplicateKeyError

from app.core.errors import ConflictError
from app.db.client import Document
from app.db.indexes import INCIDENT_ALERTS


class IncidentLinks:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[INCIDENT_ALERTS]

    async def link_many(
        self, incident_id: ObjectId, reference: str, alert_ids: list[ObjectId], *, linked_by: str
    ) -> None:
        """Insert all links or none: on a conflict the links inserted so far are removed."""
        now = datetime.now(UTC)
        docs: list[Document] = [
            {
                "incident_id": incident_id,
                "incident_reference": reference,
                "alert_id": alert_id,
                "linked_by": linked_by,
                "linked_at": now,
            }
            for alert_id in alert_ids
        ]
        try:
            await self._collection.insert_many(docs, ordered=False)
        except (BulkWriteError, DuplicateKeyError):
            await self._collection.delete_many(
                {"incident_id": incident_id, "alert_id": {"$in": alert_ids}, "linked_at": now}
            )
            raise ConflictError("One or more alerts are already linked to an incident.") from None

    async def unlink(self, incident_id: ObjectId, alert_id: ObjectId) -> bool:
        result = await self._collection.delete_one(
            {"incident_id": incident_id, "alert_id": alert_id}
        )
        return result.deleted_count == 1

    async def delete_for_incident(self, incident_id: ObjectId) -> None:
        await self._collection.delete_many({"incident_id": incident_id})

    async def alert_ids_for(self, incident_id: ObjectId, limit: int = 500) -> list[ObjectId]:
        cursor = (
            self._collection.find({"incident_id": incident_id})
            .sort("linked_at", ASCENDING)
            .limit(limit)
        )
        return [d["alert_id"] async for d in cursor if isinstance(d["alert_id"], ObjectId)]

    async def linked_among(self, alert_ids: list[ObjectId]) -> dict[ObjectId, Document]:
        """alert id -> link document, for the alerts that are already linked."""
        cursor = self._collection.find({"alert_id": {"$in": alert_ids}})
        found: dict[ObjectId, Document] = {}
        async for d in cursor:
            alert_id = d["alert_id"]
            if isinstance(alert_id, ObjectId):
                found[alert_id] = d
        return found

    async def counts(self, incident_ids: list[ObjectId]) -> dict[ObjectId, int]:
        pipeline: list[Document] = [
            {"$match": {"incident_id": {"$in": incident_ids}}},
            {"$group": {"_id": "$incident_id", "n": {"$sum": 1}}},
        ]
        cursor = await self._collection.aggregate(pipeline)
        counts: dict[ObjectId, int] = {}
        async for d in cursor:
            key, n = d["_id"], d["n"]
            if isinstance(key, ObjectId) and isinstance(n, int):
                counts[key] = n
        return counts
