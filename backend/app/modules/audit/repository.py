"""Append-only audit storage: this class deliberately exposes insert and nothing else."""

from datetime import UTC, datetime

from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.indexes import AUDIT_LOGS


class AuditRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[AUDIT_LOGS]

    async def insert(self, record: Document) -> None:
        await self._collection.insert_one({**record, "ts": datetime.now(UTC)})
