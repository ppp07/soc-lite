"""``ml_models`` (trusted manifests) and ``ml_feedback`` (analyst verdicts) collections."""

from datetime import datetime
from typing import Any

from pymongo import DESCENDING
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError

from app.db.client import Document
from app.db.indexes import ML_FEEDBACK, ML_MODELS
from app.modules.ml.schemas import ModelManifest, ModelStatus


class MlRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._models = database[ML_MODELS]
        self._feedback = database[ML_FEEDBACK]

    async def active_manifest(self) -> ModelManifest | None:
        """The active manifest, or None. A document that fails validation counts as absent
        (never trust a hand-edited manifest) and the caller reports a model error."""
        doc = await self._models.find_one({"status": ModelStatus.ACTIVE.value})
        if doc is None:
            return None
        doc.pop("_id", None)
        return ModelManifest.model_validate(doc)  # ValidationError propagates to the caller

    async def register_and_activate(self, manifest: ModelManifest) -> None:
        """Retire the current model, then insert the new one as active.

        Order matters: if the process dies in between there is no active model (scoring pauses,
        which is safe); the unique partial index makes two active models impossible.
        """
        await self._models.update_many(
            {"status": ModelStatus.ACTIVE.value},
            {"$set": {"status": ModelStatus.RETIRED.value}},
        )
        await self._models.insert_one(manifest.model_dump(mode="python"))

    async def list_models(self, limit: int = 20) -> list[Document]:
        cursor = self._models.find({}, {"_id": 0}).sort("created_at", DESCENDING).limit(limit)
        return [doc async for doc in cursor]

    async def upsert_feedback(
        self,
        alert_id: str,
        user_id: str,
        *,
        username: str,
        verdict: str,
        note: str | None,
        model_version: str | None,
        now: datetime,
    ) -> Document:
        filt = {"alert_id": alert_id, "user_id": user_id}
        update: dict[str, Any] = {
            "$set": {
                "username": username,
                "verdict": verdict,
                "note": note,
                "model_version": model_version,
                "updated_at": now,
            },
            "$setOnInsert": {"created_at": now},
        }
        try:
            await self._feedback.update_one(filt, update, upsert=True)
        except DuplicateKeyError:  # two simultaneous first-time upserts: the second just updates
            await self._feedback.update_one(filt, update)
        doc = await self._feedback.find_one(filt)
        assert doc is not None  # noqa: S101
        return doc

    async def feedback_counts(self) -> dict[str, int]:
        """Verdict -> number of alerts, counting each alert once (its latest verdict)."""
        pipeline: list[dict[str, Any]] = [
            {"$sort": {"updated_at": -1}},
            {"$group": {"_id": "$alert_id", "verdict": {"$first": "$verdict"}}},
            {"$group": {"_id": "$verdict", "n": {"$sum": 1}}},
        ]
        counts: dict[str, int] = {}
        async for row in await self._feedback.aggregate(pipeline):
            n = row["n"]
            if isinstance(n, int):
                counts[str(row["_id"])] = n
        return counts
