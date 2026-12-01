from datetime import UTC, datetime

from bson import ObjectId

from app.common.ids import parse_object_id
from app.common.pagination import decode_cursor, encode_cursor
from app.core.errors import NotFoundError
from app.db.client import Document
from app.modules.events.repository import (
    EventFilter,
    EventsRepository,
    InsertOutcome,
    to_document,
)
from app.modules.events.schemas import EventDetail, EventIn, EventOut, EventPage

_PUBLIC_FIELDS = (
    "timestamp", "ingested_at", "category", "action", "outcome", "severity", "description",
    "source_ip", "destination_ip", "source_app", "metadata",
)  # fmt: skip


def _public(doc: Document) -> Document:
    """Explicit allow-list: internal fields (severity_rank, source_key_id, ...) never leak."""
    return {"id": str(doc["_id"]), **{f: doc.get(f) for f in _PUBLIC_FIELDS}}


def _out(doc: Document) -> EventOut:
    return EventOut.model_validate(_public(doc))


class EventsService:
    def __init__(self, repository: EventsRepository) -> None:
        self._repository = repository

    async def store_batch(
        self, events: list[EventIn], *, source_key_id: str, source_id: str | None = None
    ) -> InsertOutcome:
        """Persist validated events; see ``InsertOutcome`` for the per-document result."""
        now = datetime.now(UTC)
        key_id = parse_object_id(source_key_id)
        src = parse_object_id(source_id) if source_id else None
        docs = [
            to_document(e, source_key_id=key_id, ingested_at=now, source_id=src) for e in events
        ]
        return await self._repository.insert_many(docs)

    async def get_event(self, event_id: str) -> EventDetail:
        doc = await self._repository.get(parse_object_id(event_id))
        if doc is None:
            raise NotFoundError
        return EventDetail.model_validate({**_public(doc), "raw": doc.get("raw")})

    async def get_many(self, event_ids: list[ObjectId]) -> list[EventOut]:
        """Events by id (missing ones, e.g. expired by retention, are simply absent)."""
        return [_out(d) for d in await self._repository.find_by_ids(event_ids)]

    async def search(
        self, flt: EventFilter, *, limit: int, cursor: str | None, ascending: bool
    ) -> EventPage:
        after = decode_cursor(cursor, ascending=ascending) if cursor else None
        docs = await self._repository.find_page(
            flt, limit=limit + 1, ascending=ascending, after=after
        )
        page, has_more = docs[:limit], len(docs) > limit
        next_cursor = None
        if has_more and page:
            last = page[-1]
            oid = last["_id"]
            assert isinstance(oid, ObjectId)  # noqa: S101
            ts = last["timestamp"]
            assert isinstance(ts, datetime)  # noqa: S101
            next_cursor = encode_cursor(ts, oid, ascending=ascending)
        return EventPage(items=[_out(d) for d in page], next_cursor=next_cursor)
