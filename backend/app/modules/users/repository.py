"""users collection access. Only this layer builds queries for it."""

from datetime import UTC, datetime

from bson import ObjectId
from pymongo import ASCENDING
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError

from app.core.errors import ConflictError
from app.db.client import Document
from app.db.indexes import USERS
from app.modules.users.schemas import Role, UserRecord


def _to_record(doc: Document) -> UserRecord:
    return UserRecord.model_validate({**doc, "id": str(doc["_id"])})


class UsersRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[USERS]

    async def create(
        self, *, email: str, username: str, password_hash: str, role: Role
    ) -> UserRecord:
        doc: Document = {
            "email": email,
            "username": username,
            "password_hash": password_hash,
            "role": role.value,
            "is_active": True,
            "failed_login_count": 0,
            "locked_until": None,
            "created_at": datetime.now(UTC),
            "last_login_at": None,
        }
        try:
            result = await self._collection.insert_one(doc)
        except DuplicateKeyError:
            raise ConflictError("A user with that email or username already exists.") from None
        doc["_id"] = result.inserted_id
        return _to_record(doc)

    async def get_by_id(self, user_id: ObjectId) -> UserRecord | None:
        doc = await self._collection.find_one({"_id": user_id})
        return _to_record(doc) if doc else None

    async def get_by_username(self, username: str) -> UserRecord | None:
        doc = await self._collection.find_one({"username": username})
        return _to_record(doc) if doc else None

    async def list_all(self, limit: int = 200) -> list[UserRecord]:
        cursor = self._collection.find({}).sort("username", ASCENDING).limit(limit)
        return [_to_record(doc) async for doc in cursor]

    async def list_assignable(self, limit: int = 200) -> list[UserRecord]:
        """Active users who may own a case: analysts and admins (viewers are read-only)."""
        query = {"is_active": True, "role": {"$in": [Role.ANALYST.value, Role.ADMIN.value]}}
        cursor = self._collection.find(query).sort("username", ASCENDING).limit(limit)
        return [_to_record(doc) async for doc in cursor]

    async def count_active_admins(self) -> int:
        return await self._collection.count_documents({"role": Role.ADMIN.value, "is_active": True})

    async def update(self, user_id: ObjectId, changes: Document) -> UserRecord | None:
        try:
            doc = await self._collection.find_one_and_update(
                {"_id": user_id}, {"$set": changes}, return_document=True
            )
        except DuplicateKeyError:
            raise ConflictError("A user with that email or username already exists.") from None
        return _to_record(doc) if doc else None

    async def reset_admin_password(
        self, user_id: ObjectId, *, password_hash: str, now: datetime
    ) -> UserRecord | None:
        """Replace the hash of an *active administrator* only (the filter is the guard).

        Touches nothing but the credential and the auth state that would otherwise block or
        outlive it: old tokens are revoked and any lockout is cleared.
        """
        doc = await self._collection.find_one_and_update(
            {"_id": user_id, "role": Role.ADMIN.value, "is_active": True},
            {
                "$set": {
                    "password_hash": password_hash,
                    "tokens_valid_from": now,
                    "failed_login_count": 0,
                    "locked_until": None,
                }
            },
            return_document=True,
        )
        return _to_record(doc) if doc else None

    async def register_failed_login(
        self, user_id: ObjectId, *, lock_after: int, lock_until: datetime
    ) -> bool:
        """Increment the failure counter; lock the account at the threshold.

        Returns True when this failure triggered a lockout.
        """
        doc = await self._collection.find_one_and_update(
            {"_id": user_id}, {"$inc": {"failed_login_count": 1}}, return_document=True
        )
        count = doc.get("failed_login_count") if doc else None
        if isinstance(count, int) and count >= lock_after:
            # Conditional on the counter still being at the threshold: of several concurrent
            # failing attempts only one wins the transition (and reports the lockout).
            result = await self._collection.update_one(
                {"_id": user_id, "failed_login_count": {"$gte": lock_after}},
                {"$set": {"locked_until": lock_until, "failed_login_count": 0}},
            )
            return result.modified_count == 1
        return False

    async def register_successful_login(self, user_id: ObjectId) -> None:
        await self._collection.update_one(
            {"_id": user_id},
            {
                "$set": {
                    "failed_login_count": 0,
                    "locked_until": None,
                    "last_login_at": datetime.now(UTC),
                }
            },
        )
