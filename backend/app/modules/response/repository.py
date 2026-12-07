"""``playbooks`` and ``playbook_executions`` access. Typed values only; every state change is a
compare-and-set so concurrent requests cannot both win (MongoDB has no multi-document
transactions here)."""

from datetime import datetime
from typing import Any

from bson import ObjectId
from pymongo import ASCENDING, DESCENDING, ReturnDocument
from pymongo.asynchronous.database import AsyncDatabase

from app.db.indexes import COUNTERS, PLAYBOOK_EXECUTIONS, PLAYBOOKS
from app.modules.response.schemas import ExecutionStatus

Doc = dict[str, Any]
ACTIVE_VALUES = ("pending_approval", "approved", "running")


class PlaybooksRepository:
    def __init__(self, database: AsyncDatabase[Doc]) -> None:
        self._collection = database[PLAYBOOKS]

    async def insert(self, document: Doc) -> ObjectId:
        result = await self._collection.insert_one(document)
        inserted = result.inserted_id
        assert isinstance(inserted, ObjectId)  # noqa: S101
        return inserted

    async def get(self, playbook_id: ObjectId) -> Doc | None:
        return await self._collection.find_one({"_id": playbook_id})

    async def list(self, *, enabled: bool | None) -> list[Doc]:
        query: Doc = {} if enabled is None else {"enabled": enabled}
        cursor = self._collection.find(query).sort("name_key", ASCENDING).limit(500)
        return [d async for d in cursor]

    async def update_if_version(
        self, playbook_id: ObjectId, expected_version: int, changes: Doc
    ) -> Doc | None:
        """Optimistic concurrency: applies only if nobody saved since the caller read it."""
        return await self._collection.find_one_and_update(
            {"_id": playbook_id, "version": expected_version},
            {"$set": changes, "$inc": {"version": 1}},
            return_document=ReturnDocument.AFTER,
        )


class ExecutionsRepository:
    def __init__(self, database: AsyncDatabase[Doc]) -> None:
        self._collection = database[PLAYBOOK_EXECUTIONS]
        self._counters = database[COUNTERS]

    async def next_sequence(self) -> int:
        doc = await self._counters.find_one_and_update(
            {"_id": "execution"},
            {"$inc": {"seq": 1}},
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
        assert doc is not None  # noqa: S101
        seq = doc["seq"]
        assert isinstance(seq, int)  # noqa: S101
        return seq

    async def insert(self, document: Doc) -> ObjectId:
        """Raises DuplicateKeyError when an active execution already exists for the pair."""
        result = await self._collection.insert_one(document)
        inserted = result.inserted_id
        assert isinstance(inserted, ObjectId)  # noqa: S101
        return inserted

    async def get(self, execution_id: ObjectId) -> Doc | None:
        return await self._collection.find_one({"_id": execution_id})

    async def active_for(self, incident_id: ObjectId, playbook_id: ObjectId) -> Doc | None:
        return await self._collection.find_one(
            {"incident_id": incident_id, "playbook_id": playbook_id, "active": True}
        )

    async def count_active(self) -> int:
        return await self._collection.count_documents({"active": True}, limit=10_001)

    async def transition(
        self,
        execution_id: ObjectId,
        expected: ExecutionStatus,
        changes: Doc,
        *,
        extra_filter: Doc | None = None,
        finish: bool = False,
    ) -> Doc | None:
        """Compare-and-set on status. ``finish`` also clears ``active`` so the pair can run again.
        Returns the updated document, or None when the status was no longer ``expected``."""
        update = {**changes, **({"active": False} if finish else {})}
        return await self._collection.find_one_and_update(
            {"_id": execution_id, "status": expected.value, **(extra_filter or {})},
            {"$set": update},
            return_document=ReturnDocument.AFTER,
        )

    async def set_step(
        self, execution_id: ObjectId, run_token: str, index: int, step: Doc, now: datetime
    ) -> bool:
        """Write one step's outcome, only while this run still owns the execution."""
        result = await self._collection.update_one(
            {"_id": execution_id, "status": "running", "run_token": run_token},
            {"$set": {f"steps.{index}": step, "heartbeat_at": now}},
        )
        return result.matched_count == 1

    async def request_cancel(self, execution_id: ObjectId, by: Doc, now: datetime) -> Doc | None:
        return await self._collection.find_one_and_update(
            {"_id": execution_id, "status": "running"},
            {"$set": {"cancel_requested": True, "cancelled_by": by, "cancel_requested_at": now}},
            return_document=ReturnDocument.AFTER,
        )

    async def find_page(
        self,
        *,
        incident_id: ObjectId | None,
        playbook_id: ObjectId | None,
        statuses: tuple[str, ...],
        limit: int,
        after: tuple[datetime, ObjectId] | None,
    ) -> list[Doc]:
        query: dict[str, Any] = {}
        if incident_id is not None:
            query["incident_id"] = incident_id
        if playbook_id is not None:
            query["playbook_id"] = playbook_id
        if statuses:
            query["status"] = {"$in": list(statuses)}
        if after is not None:
            ts, oid = after
            keyset = {
                "$or": [{"requested_at": {"$lt": ts}}, {"requested_at": ts, "_id": {"$lt": oid}}]
            }
            query = {"$and": [query, keyset]} if query else keyset
        cursor = self._collection.find(query).sort(
            [("requested_at", DESCENDING), ("_id", DESCENDING)]
        )
        return [d async for d in cursor.limit(limit)]

    async def stale_running(self, before: datetime) -> list[Doc]:
        cursor = self._collection.find(
            {"status": "running", "heartbeat_at": {"$lt": before}}
        ).limit(100)
        return [d async for d in cursor]
