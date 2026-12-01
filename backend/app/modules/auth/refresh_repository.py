"""``refresh_tokens`` collection access.

Only SHA-256 hashes of tokens are stored. Every state change is a single conditional update,
so concurrent requests cannot both win a rotation.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from bson import ObjectId
from pymongo import ReturnDocument
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.indexes import REFRESH_TOKENS

_PURGE_LAG = timedelta(days=1)


@dataclass(frozen=True, slots=True)
class StoredToken:
    id: ObjectId
    family_id: ObjectId
    user_id: str
    family_started_at: datetime
    absolute_expires_at: datetime
    idle_expires_at: datetime
    used_at: datetime | None
    revoked_at: datetime | None


def _to_stored(doc: Document) -> StoredToken:
    def aware(value: object) -> datetime | None:
        if not isinstance(value, datetime):
            return None
        return value if value.tzinfo else value.replace(tzinfo=UTC)

    oid, family, user = doc["_id"], doc["family_id"], doc["user_id"]
    assert isinstance(oid, ObjectId)  # noqa: S101
    assert isinstance(family, ObjectId)  # noqa: S101
    assert isinstance(user, str)  # noqa: S101
    started = aware(doc["family_started_at"])
    absolute = aware(doc["absolute_expires_at"])
    idle = aware(doc["idle_expires_at"])
    assert started  # noqa: S101
    assert absolute  # noqa: S101
    assert idle  # noqa: S101
    return StoredToken(
        id=oid,
        family_id=family,
        user_id=user,
        family_started_at=started,
        absolute_expires_at=absolute,
        idle_expires_at=idle,
        used_at=aware(doc.get("used_at")),
        revoked_at=aware(doc.get("revoked_at")),
    )


class RefreshTokensRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[REFRESH_TOKENS]

    async def insert(
        self,
        *,
        token_hash: str,
        family_id: ObjectId,
        user_id: str,
        family_started_at: datetime,
        idle_expires_at: datetime,
        absolute_expires_at: datetime,
        now: datetime,
        ip: str | None,
        user_agent: str | None,
    ) -> None:
        await self._collection.insert_one(
            {
                "token_hash": token_hash,
                "family_id": family_id,
                "user_id": user_id,
                "family_started_at": family_started_at,
                "idle_expires_at": idle_expires_at,
                "absolute_expires_at": absolute_expires_at,
                "purge_at": absolute_expires_at + _PURGE_LAG,
                "created_at": now,
                "used_at": None,
                "revoked_at": None,
                "revoked_reason": None,
                "ip": ip,
                "user_agent": user_agent,
            }
        )

    async def consume(self, token_hash: str, now: datetime) -> StoredToken | None:
        """Atomically mark a live token used. Exactly one concurrent caller gets it."""
        doc = await self._collection.find_one_and_update(
            {
                "token_hash": token_hash,
                "used_at": None,
                "revoked_at": None,
                "idle_expires_at": {"$gt": now},
                "absolute_expires_at": {"$gt": now},
            },
            {"$set": {"used_at": now}},
            return_document=ReturnDocument.AFTER,
        )
        return _to_stored(doc) if doc else None

    async def find(self, token_hash: str) -> StoredToken | None:
        doc = await self._collection.find_one({"token_hash": token_hash})
        return _to_stored(doc) if doc else None

    async def revoke_family(self, family_id: ObjectId, reason: str, now: datetime) -> int:
        result = await self._collection.update_many(
            {"family_id": family_id, "revoked_at": None},
            {"$set": {"revoked_at": now, "revoked_reason": reason}},
        )
        return result.modified_count

    async def revoke_all_for_user(self, user_id: str, reason: str) -> int:
        """Revoke every live family of a user; returns the number of families affected."""
        now = datetime.now(UTC)
        families = await self._collection.distinct(
            "family_id", {"user_id": user_id, "revoked_at": None}
        )
        if not families:
            return 0
        await self._collection.update_many(
            {"family_id": {"$in": families}, "revoked_at": None},
            {"$set": {"revoked_at": now, "revoked_reason": reason}},
        )
        return len(families)
