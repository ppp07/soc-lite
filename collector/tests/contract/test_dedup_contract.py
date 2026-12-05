"""Deduplication against a real MongoDB unique index (the backend's own repository and indexes)."""

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from soc_collector.mapping import EventMapper, LineOrigin, Mapped
from soc_collector.parsers import LineParser, Parsed
from tests.helpers import map_fixture, settings

NOW = datetime(2026, 12, 3, 20, 0, 0, tzinfo=UTC)
LINE = (
    "2026-12-03T19:00:00+00:00 host sshd[5]: Failed password for root from 192.0.2.1 port 22 ssh2"
)


def with_database(backend: Any, uri: str, body: Callable[[Any, Any], Awaitable[None]]) -> None:
    async def run() -> None:
        client: Any = backend.pymongo.AsyncMongoClient(
            uri, tz_aware=True, serverSelectionTimeoutMS=3000
        )
        name = f"soclite_collector_contract_{uuid.uuid4().hex[:12]}"
        database = client[name]
        try:
            config = backend.config
            await backend.indexes.ensure_indexes(
                database, config.Settings(_env_file=None, environment=config.Environment.TEST)
            )
            await body(database, backend.repository.EventsRepository(database))
        finally:
            await client.drop_database(name)
            await client.close()

    asyncio.run(run())


def documents(backend: Any, events: list[dict[str, Any]], key: Any) -> list[Any]:
    return [
        backend.repository.to_document(
            backend.schemas.EventIn.model_validate(e),
            ingested_at=NOW,
            source_key_id=key,
        )
        for e in events
    ]


def same_line_at(offset: int, generation: str) -> dict[str, Any]:
    parsed = LineParser(UTC, clock=lambda: NOW).parse(LINE)
    assert isinstance(parsed, Parsed)
    mapped = EventMapper(settings()).map(
        parsed.record, line=LINE, origin=LineOrigin(generation, offset)
    )
    assert isinstance(mapped, Mapped)
    return mapped.event


def test_redelivery_after_a_crash_is_stored_once(backend: Any, mongo_uri: str) -> None:
    events = map_fixture("auth_iso.log", EventMapper(settings()))[0]
    key = backend.bson.ObjectId()

    async def body(database: Any, repo: Any) -> None:
        first = await repo.insert_many(documents(backend, events, key))
        again = await repo.insert_many(documents(backend, events, key))  # same lines, same offsets
        assert (first.inserted, first.duplicates, first.failed) == (len(events), 0, [])
        assert (again.inserted, again.duplicates, again.failed) == (0, len(events), [])
        assert await database["events"].count_documents({}) == len(events)

    with_database(backend, mongo_uri, body)


def test_identical_lines_at_different_offsets_are_all_stored(backend: Any, mongo_uri: str) -> None:
    events = [same_line_at(i * 100, "a" * 32) for i in range(5)]
    assert len({e["fingerprint"] for e in events}) == 5
    assert len({str({k: v for k, v in e.items() if k != "fingerprint"}) for e in events}) == 1

    async def body(database: Any, repo: Any) -> None:
        outcome = await repo.insert_many(documents(backend, events, backend.bson.ObjectId()))
        assert (outcome.inserted, outcome.duplicates) == (5, 0)

    with_database(backend, mongo_uri, body)


def test_a_new_file_generation_reusing_an_offset_is_not_dropped_as_a_duplicate(
    backend: Any, mongo_uri: str
) -> None:
    before = same_line_at(0, "a" * 32)  # the original file
    after = same_line_at(0, "b" * 32)  # copytruncate: same offset, new generation
    assert before["fingerprint"] != after["fingerprint"]
    key = backend.bson.ObjectId()

    async def body(database: Any, repo: Any) -> None:
        await repo.insert_many(documents(backend, [before], key))
        outcome = await repo.insert_many(documents(backend, [after], key))
        assert (outcome.inserted, outcome.duplicates) == (1, 0)
        replay = await repo.insert_many(documents(backend, [before, after], key))
        assert (replay.inserted, replay.duplicates) == (0, 2)

    with_database(backend, mongo_uri, body)


def test_documented_limit_deduplication_is_per_api_key(backend: Any, mongo_uri: str) -> None:
    """Rotating to a different key makes already-stored lines look new (ADR-0014 limits)."""
    event = same_line_at(0, "a" * 32)

    async def body(database: Any, repo: Any) -> None:
        one = await repo.insert_many(documents(backend, [event], backend.bson.ObjectId()))
        two = await repo.insert_many(documents(backend, [event], backend.bson.ObjectId()))
        assert (one.inserted, two.inserted, two.duplicates) == (1, 1, 0)

    with_database(backend, mongo_uri, body)
