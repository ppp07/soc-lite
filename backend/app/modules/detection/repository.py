"""``alerts`` and ``detection_rules`` collection access. Queries use typed values only."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from bson import ObjectId
from pymongo import ASCENDING, DESCENDING
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError

from app.db.client import Document
from app.db.indexes import ALERTS, DETECTION_RULES
from app.modules.detection.schemas import OPEN_STATUSES, AlertStatus
from app.modules.events.schemas import Severity


@dataclass(frozen=True, slots=True)
class AlertFilter:
    severities: tuple[Severity, ...] = ()
    min_severity: Severity | None = None
    statuses: tuple[AlertStatus, ...] = ()
    rule_key: str | None = None
    technique_id: str | None = None
    ip: str | None = None
    assignee_id: str | None = None
    unassigned: bool = False
    start: datetime | None = None  # created_at, inclusive
    end: datetime | None = None  # created_at, exclusive


def build_alert_query(flt: AlertFilter) -> dict[str, Any]:
    query: dict[str, Any] = {}
    sev: dict[str, Any] = {}
    if flt.severities:
        sev["$in"] = [s.rank for s in flt.severities]
    if flt.min_severity is not None:
        sev["$gte"] = flt.min_severity.rank
    if sev:
        query["severity_rank"] = sev
    if flt.statuses:
        query["status"] = {"$in": [s.value for s in flt.statuses]}
    for field, plain in (
        ("rule_key", flt.rule_key),
        ("mitre.technique_id", flt.technique_id),
        ("entities.ips", flt.ip),
    ):
        if plain is not None:
            query[field] = plain
    if flt.unassigned:
        query["assignee_id"] = None  # matches absent and null
    elif flt.assignee_id is not None:
        query["assignee_id"] = flt.assignee_id
    window: dict[str, datetime] = {}
    if flt.start is not None:
        window["$gte"] = flt.start
    if flt.end is not None:
        window["$lt"] = flt.end
    if window:
        query["created_at"] = window
    return query


def version_of(alert: Document) -> int:
    """The alert's write version. Alerts created before versioning have none: that is 0."""
    value = alert.get("version")
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _version_filter(expected: int) -> Any:
    # ``None`` also matches a missing field, so legacy alerts (no version) are version 0.
    return {"$in": [0, None]} if expected == 0 else expected


class AlertsRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[ALERTS]

    async def insert(self, alert: Document) -> ObjectId | None:
        """Insert; returns None when the fingerprint already exists (a duplicate window)."""
        try:
            result = await self._collection.insert_one(alert)
        except DuplicateKeyError:
            return None
        inserted = result.inserted_id
        assert isinstance(inserted, ObjectId)  # noqa: S101
        return inserted

    async def get(self, alert_id: ObjectId) -> Document | None:
        return await self._collection.find_one({"_id": alert_id})

    async def find_recent_open(self, since: datetime, limit: int) -> tuple[list[Document], bool]:
        """Open alerts seen at or after ``since``, newest first; True when ``limit`` cut the list.

        Only what correlation needs is read (no evidence ids, params or details).
        """
        cursor = (
            self._collection.find(
                {
                    "status": {"$in": [s.value for s in OPEN_STATUSES]},
                    "last_seen": {"$gte": since},
                },
                {
                    "rule_key": 1,
                    "rule_name": 1,
                    "severity": 1,
                    "first_seen": 1,
                    "last_seen": 1,
                    "entities": 1,
                },
            )
            .sort([("last_seen", DESCENDING), ("_id", DESCENDING)])
            .limit(limit + 1)
        )
        docs = [d async for d in cursor]
        return docs[:limit], len(docs) > limit

    async def find_by_ids(self, ids: list[ObjectId]) -> list[Document]:
        return [d async for d in self._collection.find({"_id": {"$in": ids}})]

    async def get_by_fingerprint(self, fingerprint: str) -> Document | None:
        return await self._collection.find_one({"fingerprint": fingerprint})

    async def find_merge_target(
        self, rule_key: str, entity_key: str, *, seen_from: datetime, seen_to: datetime
    ) -> Document | None:
        """Latest alert for the same rule+entity whose activity overlaps/abuts the range.

        An open alert is preferred; only when none matches is a closed one returned (so the
        caller can suppress re-raising it). A closed alert never shadows an open one.
        """
        query: dict[str, Any] = {
            "rule_key": rule_key,
            "entity_key": entity_key,
            "last_seen": {"$gte": seen_from},
            "first_seen": {"$lte": seen_to},
        }
        newest = [("last_seen", DESCENDING)]
        open_values = [s.value for s in OPEN_STATUSES]
        found = await self._collection.find_one(
            {**query, "status": {"$in": open_values}}, sort=newest
        )
        if found is not None:
            return found
        return await self._collection.find_one(query, sort=newest)

    async def entity_spans(
        self, *, since: datetime, exclude_rule_key: str
    ) -> list[tuple[str, datetime, datetime]]:
        """(ip, first_seen, last_seen) of every alert not raised by ``exclude_rule_key``.

        Used to keep windows already flagged by rules out of model training.
        """
        query = {"rule_key": {"$ne": exclude_rule_key}, "last_seen": {"$gte": since}}
        cursor = self._collection.find(
            query, {"entities.ips": 1, "first_seen": 1, "last_seen": 1, "_id": 0}
        )
        spans: list[tuple[str, datetime, datetime]] = []
        async for doc in cursor:
            entities, first, last = doc.get("entities"), doc.get("first_seen"), doc.get("last_seen")
            ips = entities.get("ips") if isinstance(entities, dict) else None
            if isinstance(ips, list) and isinstance(first, datetime) and isinstance(last, datetime):
                spans.extend((ip, first, last) for ip in ips if isinstance(ip, str))
        return spans

    async def update_open(
        self, alert_id: ObjectId, changes: Document, expected_version: int
    ) -> bool:
        """Compare-and-set merge: applies ``changes`` only if the alert is still open *and*
        still at ``expected_version`` (the version the changes were computed from), and bumps
        the version in the same atomic update. False means closed or changed by someone else.
        """
        result = await self._collection.update_one(
            {
                "_id": alert_id,
                "status": {"$in": [s.value for s in OPEN_STATUSES]},
                "version": _version_filter(expected_version),
            },
            {"$set": changes, "$inc": {"version": 1}},
        )
        return result.matched_count == 1

    async def transition(
        self, alert_id: ObjectId, expected: AlertStatus, changes: Document
    ) -> bool:
        """Compare-and-set on status: False when someone else moved the alert first."""
        result = await self._collection.update_one(
            {"_id": alert_id, "status": expected.value},
            {"$set": changes, "$inc": {"version": 1}},
        )
        return result.matched_count == 1

    async def set_assignee(
        self, alert_id: ObjectId, expected_assignee: str | None, changes: Document
    ) -> bool:
        """Compare-and-set on the assignee, and only while open (a closed alert's ownership is
        history). False when the alert closed or someone else changed the assignee first."""
        result = await self._collection.update_one(
            {
                "_id": alert_id,
                "status": {"$in": [s.value for s in OPEN_STATUSES]},
                # None also matches a missing field (alerts from before Day 7).
                "assignee_id": expected_assignee,
            },
            {"$set": changes, "$inc": {"version": 1}},
        )
        return result.matched_count == 1

    async def find_page(
        self,
        flt: AlertFilter,
        *,
        limit: int,
        ascending: bool,
        after: tuple[datetime, ObjectId] | None,
    ) -> list[Document]:
        query = build_alert_query(flt)
        if after is not None:
            ts, oid = after
            op = "$gt" if ascending else "$lt"
            keyset = {"$or": [{"created_at": {op: ts}}, {"created_at": ts, "_id": {op: oid}}]}
            query = {"$and": [query, keyset]} if query else keyset
        direction = ASCENDING if ascending else DESCENDING
        cursor = self._collection.find(query).sort([("created_at", direction), ("_id", direction)])
        return [doc async for doc in cursor.limit(limit)]


class RuleConfigRepository:
    """Per-rule overrides. Absent document = defaults (enabled, default params)."""

    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[DETECTION_RULES]

    async def list_all(self) -> list[Document]:
        return [doc async for doc in self._collection.find({})]

    async def get(self, key: str) -> Document | None:
        return await self._collection.find_one({"key": key})

    async def upsert(self, key: str, changes: Document) -> None:
        await self._collection.update_one({"key": key}, {"$set": changes}, upsert=True)
