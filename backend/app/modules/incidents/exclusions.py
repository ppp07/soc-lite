"""``correlation_exclusions``: alerts an analyst removed from an automatic incident.

An alert listed here is never grouped automatically again, so an analyst's override is not undone
by the next correlation run (ADR-0018). Manual linking is unaffected.
"""

import contextlib
from datetime import UTC, datetime

from bson import ObjectId
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError

from app.db.client import Document
from app.db.indexes import CORRELATION_EXCLUSIONS


class CorrelationExclusions:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[CORRELATION_EXCLUSIONS]

    async def add(self, alert_id: ObjectId, *, incident_reference: str, by: str) -> None:
        with contextlib.suppress(DuplicateKeyError):  # already excluded
            await self._collection.insert_one(
                {
                    "alert_id": alert_id,
                    "incident_reference": incident_reference,
                    "excluded_by": by,
                    "excluded_at": datetime.now(UTC),
                }
            )

    async def among(self, alert_ids: list[ObjectId]) -> set[ObjectId]:
        cursor = self._collection.find({"alert_id": {"$in": alert_ids}}, {"alert_id": 1})
        return {d["alert_id"] async for d in cursor if isinstance(d["alert_id"], ObjectId)}
