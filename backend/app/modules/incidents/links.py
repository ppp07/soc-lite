"""``incident_alerts``: the alert<->incident relation, one document per link.

Kept free of detection/incident imports so both modules can use it. The unique index on
``alert_id`` makes duplicate relationships impossible at the database level (ADR-0010).
"""

import contextlib
from datetime import UTC, datetime

from bson import ObjectId
from pymongo import ASCENDING
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import BulkWriteError, DuplicateKeyError

from app.core.errors import ConflictError
from app.db.client import Document
from app.db.indexes import INCIDENT_ALERTS

ALREADY_LINKED = "One or more alerts are already linked to an incident."
DUPLICATE_KEY_CODE = 11000


def _only_duplicate_key_errors(exc: BulkWriteError) -> bool:
    errors = exc.details.get("writeErrors") if exc.details else None
    return (
        isinstance(errors, list)
        and len(errors) > 0
        and all(isinstance(e, dict) and e.get("code") == DUPLICATE_KEY_CODE for e in errors)
    )


class IncidentLinks:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[INCIDENT_ALERTS]

    async def link_many(
        self,
        incident_id: ObjectId,
        reference: str,
        alert_ids: list[ObjectId],
        *,
        linked_by: str,
        max_total: int,
        method: str = "manual",
        reasons: dict[ObjectId, Document] | None = None,
    ) -> ObjectId:
        """Insert all links or none; returns the batch id that tags this call's links.

        A conflict (an alert already linked elsewhere) or exceeding ``max_total`` links for
        the incident removes the links inserted by this call. Only genuine duplicate-key
        errors are reported as conflicts; any other database error is rolled back and re-raised.
        """
        now = datetime.now(UTC)
        # Every rollback targets this id, never a timestamp: two requests in the same
        # millisecond must not be able to remove each other's links.
        batch = ObjectId()
        docs: list[Document] = [
            {
                "incident_id": incident_id,
                "incident_reference": reference,
                "alert_id": alert_id,
                "linked_by": linked_by,
                "linked_at": now,
                "batch": batch,
                "method": method,
                "correlation": (reasons or {}).get(alert_id),
            }
            for alert_id in alert_ids
        ]
        try:
            await self._collection.insert_many(docs, ordered=False)
        except DuplicateKeyError:
            await self.unlink_batch(incident_id, batch)
            raise ConflictError(ALREADY_LINKED) from None
        except BulkWriteError as exc:
            await self.unlink_batch(incident_id, batch)
            if _only_duplicate_key_errors(exc):
                raise ConflictError(ALREADY_LINKED) from None
            raise
        # Checked after the insert so concurrent requests cannot both slip under the cap.
        if await self._collection.count_documents({"incident_id": incident_id}) > max_total:
            await self.unlink_batch(incident_id, batch)
            raise ConflictError(f"An incident can hold at most {max_total} alerts.")
        return batch

    async def unlink_batch(self, incident_id: ObjectId, batch: ObjectId) -> None:
        """Remove exactly the links written by one ``link_many`` call."""
        await self._collection.delete_many({"incident_id": incident_id, "batch": batch})

    async def delete_for_incident(self, incident_id: ObjectId) -> None:
        await self._collection.delete_many({"incident_id": incident_id})

    async def unlink(self, incident_id: ObjectId, alert_id: ObjectId) -> Document | None:
        """Remove one link and return it (so a failed follow-up can restore it)."""
        return await self._collection.find_one_and_delete(
            {"incident_id": incident_id, "alert_id": alert_id}
        )

    async def restore(self, link: Document) -> None:
        # If the alert was linked elsewhere in the meantime the unique index refuses: leave it.
        with contextlib.suppress(DuplicateKeyError):
            await self._collection.insert_one(link)

    async def links_for(self, incident_id: ObjectId, limit: int) -> list[Document]:
        cursor = (
            self._collection.find({"incident_id": incident_id})
            .sort([("linked_at", ASCENDING), ("_id", ASCENDING)])
            .limit(limit)
        )
        return [d async for d in cursor]

    async def count_for(self, incident_id: ObjectId) -> int:
        return await self._collection.count_documents({"incident_id": incident_id})

    async def alert_ids_for(self, incident_id: ObjectId, limit: int) -> list[ObjectId]:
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
