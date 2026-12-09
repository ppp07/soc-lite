"""events collection access. The only layer that builds queries for it.

Queries are assembled exclusively from typed values (enums, validated IPs, datetimes,
ObjectIds); no user-supplied dict ever reaches a filter.
"""

from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from bson import ObjectId
from pymongo import ASCENDING, DESCENDING
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import BulkWriteError

from app.db.client import Document
from app.db.indexes import EVENTS
from app.modules.events.schemas import Category, EventIn, Outcome, Severity

_DUPLICATE_KEY = 11000
_SCAN_PROJECTION = {
    "timestamp": 1, "category": 1, "action": 1, "outcome": 1, "severity": 1,
    "source_ip": 1, "destination_ip": 1, "source_app": 1,
    "metadata.username": 1, "metadata.status_code": 1,
    # The web rules (ADR-0015). Only these three scalars, never the whole metadata document.
    "metadata.method": 1, "metadata.path": 1, "metadata.user_agent": 1,
    # The e-commerce rules (Day 24): a short, validated machine reason (see normalization._reason).
    "metadata.reason": 1,
}  # fmt: skip


@dataclass(frozen=True, slots=True)
class EventFilter:
    severities: tuple[Severity, ...] = ()
    min_severity: Severity | None = None
    category: Category | None = None
    action: str | None = None
    outcome: Outcome | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_app: str | None = None
    # metadata filters: exact values, or an anchored prefix; never a pattern
    method: str | None = None
    status_code: int | None = None
    status_class: int | None = None  # 1..5: [class*100, class*100+100)
    path: str | None = None
    path_prefix: str | None = None
    host: str | None = None
    username: str | None = None
    start: datetime | None = None  # inclusive
    end: datetime | None = None  # exclusive


def prefix_upper_bound(prefix: str) -> str:
    """Smallest string greater than every string that starts with ``prefix``.

    ``[prefix, bound)`` is then exactly "starts with prefix" as a range, so a prefix search
    needs no ``$regex``. Raises ``ValueError`` when no bound exists (a prefix made only of the
    highest code point, which no stored path contains).
    """
    chars = list(prefix)
    while chars:
        code = ord(chars[-1])
        if code < 0x10FFFF:
            nxt = code + 1
            if 0xD800 <= nxt <= 0xDFFF:  # surrogates are not encodable; skip past them
                nxt = 0xE000
            chars[-1] = chr(nxt)
            return "".join(chars)
        chars.pop()
    msg = "prefix has no upper bound"
    raise ValueError(msg)


def build_query(flt: EventFilter) -> dict[str, Any]:
    query: dict[str, Any] = {}
    sev: dict[str, Any] = {}
    if flt.severities:
        sev["$in"] = [s.rank for s in flt.severities]
    if flt.min_severity is not None:
        sev["$gte"] = flt.min_severity.rank
    if sev:
        query["severity_rank"] = sev
    for field, value in (
        ("category", flt.category),
        ("outcome", flt.outcome),
    ):
        if value is not None:
            query[field] = value.value
    for field, plain in (
        ("action", flt.action),
        ("source_ip", flt.source_ip),
        ("destination_ip", flt.destination_ip),
        ("source_app", flt.source_app),
    ):
        if plain is not None:
            query[field] = plain
    for field, exact in (
        ("metadata.method", flt.method),
        ("metadata.status_code", flt.status_code),
        ("metadata.path", flt.path),
        ("metadata.host", flt.host),
        ("metadata.username", flt.username),
    ):
        if exact is not None:
            query[field] = exact
    if flt.status_class is not None:
        query["metadata.status_code"] = {
            "$gte": flt.status_class * 100,
            "$lt": flt.status_class * 100 + 100,
        }
    if flt.path_prefix is not None:
        query["metadata.path"] = {
            "$gte": flt.path_prefix,
            "$lt": prefix_upper_bound(flt.path_prefix),
        }
    window: dict[str, datetime] = {}
    if flt.start is not None:
        window["$gte"] = flt.start
    if flt.end is not None:
        window["$lt"] = flt.end
    if window:
        query["timestamp"] = window
    return query


def to_document(
    event: EventIn,
    *,
    source_key_id: ObjectId,
    ingested_at: datetime,
    source_id: ObjectId | None = None,
) -> Document:
    doc: Document = {
        "timestamp": event.timestamp,
        "ingested_at": ingested_at,
        "category": event.category.value,
        "action": event.action,
        "outcome": event.outcome.value,
        "severity": event.severity.value,
        "severity_rank": event.severity.rank,
        "description": event.description,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "source_app": event.source_app,
        "metadata": event.metadata,
        "raw": event.raw,
        "source_key_id": source_key_id,
    }
    if source_id is not None:
        doc["source_id"] = source_id  # internal: never part of the public event contract
    if event.fingerprint is not None:
        doc["fingerprint"] = event.fingerprint
    return doc


@dataclass(frozen=True, slots=True)
class InsertOutcome:
    inserted: int
    duplicates: int
    failed: list[int]  # indices into the submitted list


class EventsRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._collection = database[EVENTS]

    async def insert_many(self, documents: list[Document]) -> "InsertOutcome":
        """Insert unordered; report per-document outcomes instead of failing the whole batch.

        Duplicates are fingerprint hits (already stored). ``failed`` are documents that were
        NOT stored for any other reason, so resubmitting exactly those is safe.
        """
        if not documents:
            return InsertOutcome(0, 0, [])
        try:
            result = await self._collection.insert_many(documents, ordered=False)
        except BulkWriteError as exc:
            errors = exc.details.get("writeErrors", [])
            duplicates = sum(1 for e in errors if e.get("code") == _DUPLICATE_KEY)
            failed = sorted(int(e["index"]) for e in errors if e.get("code") != _DUPLICATE_KEY)
            return InsertOutcome(int(exc.details.get("nInserted", 0)), duplicates, failed)
        return InsertOutcome(len(result.inserted_ids), 0, [])

    async def get(self, event_id: ObjectId) -> Document | None:
        return await self._collection.find_one({"_id": event_id})

    async def find_page(
        self,
        flt: EventFilter,
        *,
        limit: int,
        ascending: bool,
        after: tuple[datetime, ObjectId] | None,
    ) -> list[Document]:
        query = build_query(flt)
        if after is not None:
            ts, oid = after
            op = "$gt" if ascending else "$lt"
            keyset = {"$or": [{"timestamp": {op: ts}}, {"timestamp": ts, "_id": {op: oid}}]}
            query = {"$and": [query, keyset]} if query else keyset
        direction = ASCENDING if ascending else DESCENDING
        cursor = self._collection.find(query).sort([("timestamp", direction), ("_id", direction)])
        return [doc async for doc in cursor.limit(limit)]

    async def scan(
        self, *, start: datetime, end: datetime, categories: frozenset[Category] | None, limit: int
    ) -> tuple[list[Document], bool]:
        """Events in ``[start, end]`` for detection: only the fields rules need (no ``raw``).

        Newest events win when ``limit`` is hit, so a flood cannot hide the most recent
        activity. Returns (documents, truncated).
        """
        return await self._projected({"timestamp": {"$gte": start, "$lte": end}}, categories, limit)

    async def stream_auth_horizon(
        self, *, start: datetime, end: datetime, limit: int
    ) -> AsyncIterator[Document]:
        """Authentication successes and failures in ``[start, end]``, newest first, streamed.

        Yields at most ``limit`` documents (callers pass ``cap + 1`` to detect truncation).
        Streaming keeps memory at one document at a time; same minimal projection as ``scan``.
        """
        query: dict[str, Any] = {
            "timestamp": {"$gte": start, "$lte": end},
            "category": Category.AUTHENTICATION.value,
            "outcome": {"$in": [Outcome.FAILURE.value, Outcome.SUCCESS.value]},
        }
        cursor = self._collection.find(query, _SCAN_PROJECTION).sort("timestamp", DESCENDING)
        async for doc in cursor.limit(limit):
            yield doc

    async def scan_late(
        self,
        *,
        ingested_since: datetime,
        oldest: datetime,
        before: datetime,
        categories: frozenset[Category] | None,
        limit: int,
    ) -> tuple[list[Document], bool]:
        """Events *stored* since ``ingested_since`` whose event time is in ``[oldest, before)``.

        These are late arrivals: stamped earlier than a normal scan looks back, but only just
        received (a forwarder catching up after an outage). Same projection as ``scan``.
        """
        query: dict[str, Any] = {
            "ingested_at": {"$gte": ingested_since},
            "timestamp": {"$gte": oldest, "$lt": before},
        }
        return await self._projected(query, categories, limit)

    async def scan_related(
        self,
        *,
        start: datetime,
        end: datetime,
        categories: frozenset[Category] | None,
        source_ips: Sequence[str],
        usernames: Sequence[str],
        limit: int,
    ) -> tuple[list[Document], bool]:
        """Events in ``[start, end]`` from the given source IPs or accounts only.

        Gives a late event its neighbours (the rest of a burst) without loading every entity's
        history for the whole period.
        """
        clauses: list[dict[str, Any]] = []
        if source_ips:
            clauses.append({"source_ip": {"$in": list(source_ips)}})
        if usernames:
            clauses.append({"metadata.username": {"$in": list(usernames)}})
        if not clauses:
            return [], False
        query: dict[str, Any] = {"timestamp": {"$gte": start, "$lte": end}, "$or": clauses}
        return await self._projected(query, categories, limit)

    async def _projected(
        self, query: dict[str, Any], categories: frozenset[Category] | None, limit: int
    ) -> tuple[list[Document], bool]:
        if categories is not None:
            query["category"] = {"$in": sorted(c.value for c in categories)}
        cursor = self._collection.find(query, _SCAN_PROJECTION).sort("timestamp", DESCENDING)
        docs = [doc async for doc in cursor.limit(limit + 1)]
        return docs[:limit], len(docs) > limit

    async def find_by_ids(self, ids: list[ObjectId]) -> list[Document]:
        if not ids:
            return []
        cursor = self._collection.find({"_id": {"$in": ids}}).sort("timestamp", ASCENDING)
        return [doc async for doc in cursor]
