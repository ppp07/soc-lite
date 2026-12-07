"""Correlation under concurrency and failure: no duplicate incidents, no orphaned links, closed
incidents untouched. Real MongoDB (no transactions are used or assumed)."""

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from bson import ObjectId
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.db.client import Document, create_client
from app.db.indexes import INCIDENT_ALERTS, INCIDENTS, ensure_indexes
from app.modules.activity.repository import ActivityRepository
from app.modules.activity.service import ActivityService
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService
from app.modules.incidents.auto_grouping import (
    IncidentCorrelationService,
    alert_facts,
    build_correlation_service,
)
from app.modules.incidents.correlation import Attachment, IncidentFacts, Reason
from app.modules.incidents.links import IncidentLinks
from app.modules.incidents.schemas import IncidentStatus

pytestmark = [pytest.mark.mongo, pytest.mark.anyio]

NOW = datetime.now(UTC)
IP = "198.51.100.7"


class Stack:
    def __init__(self, database: AsyncDatabase[Document], settings: Settings) -> None:
        self.database = database
        self.settings = settings

    def service(self) -> IncidentCorrelationService:
        return build_correlation_service(
            self.settings,
            self.database,
            ActivityService(ActivityRepository(self.database)),
            AuditService(AuditRepository(self.database)),
        )

    async def add_alerts(self, n: int, *, ip: str = IP) -> list[ObjectId]:
        docs: list[Document] = []
        for i in range(n):
            first = NOW - timedelta(minutes=30 - i)
            oid = ObjectId()
            docs.append(
                {
                    "_id": oid,
                    "fingerprint": str(oid),
                    "rule_key": "auth.brute_force",
                    "rule_name": "Brute force",
                    "severity": "high",
                    "status": "new",
                    "entities": {"ips": [ip], "users": []},
                    "first_seen": first,
                    "last_seen": first + timedelta(minutes=1),
                }
            )
        result = await self.database["alerts"].insert_many(docs)
        return list(result.inserted_ids)

    async def count(self, collection: str, **query: Any) -> int:
        return await self.database[collection].count_documents(query)


@pytest.fixture
async def stack(db_settings: Settings) -> AsyncIterator[Stack]:
    client = create_client(db_settings)
    try:
        database = client[db_settings.mongodb_db]
        await ensure_indexes(database, db_settings)
        yield Stack(database, db_settings)
    finally:
        await client.close()


async def test_concurrent_runs_create_exactly_one_incident(stack: Stack) -> None:
    ids = await stack.add_alerts(6)
    summaries = await asyncio.gather(*(stack.service().run() for _ in range(6)))
    assert await stack.count(INCIDENTS) == 1
    assert await stack.count(INCIDENT_ALERTS) == len(ids)  # each alert linked once
    assert sum(s.incidents_created for s in summaries) == 1
    assert all(s.errors == 0 for s in summaries)
    # Losers left nothing behind: every link points to the one existing incident.
    incident = await stack.database[INCIDENTS].find_one({})
    assert incident is not None
    assert await stack.count(INCIDENT_ALERTS, incident_id=incident["_id"]) == len(ids)


async def test_concurrent_runs_over_growing_data_converge(stack: Stack) -> None:
    await stack.add_alerts(3)
    first = asyncio.gather(*(stack.service().run() for _ in range(3)))
    await stack.add_alerts(3)
    await first
    await asyncio.gather(*(stack.service().run() for _ in range(3)))
    assert await stack.count(INCIDENTS) == 1
    assert await stack.count(INCIDENT_ALERTS) == 6


async def test_a_stale_view_loses_the_race_cleanly(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = await stack.add_alerts(3)
    assert (await stack.service().run()).incidents_created == 1
    before = await stack.count(INCIDENT_ALERTS)

    async def stale(self: IncidentLinks, alert_ids: list[ObjectId]) -> dict[ObjectId, Document]:
        return {}  # pretends nothing is linked yet, as a concurrent run would have seen

    monkeypatch.setattr(IncidentLinks, "linked_among", stale)
    summary = await stack.service().run()
    assert summary.incidents_created == 0
    assert summary.conflicts == 1
    assert summary.errors == 0
    assert await stack.count(INCIDENT_ALERTS) == before == len(ids)
    assert await stack.count(INCIDENTS) == 1  # no duplicate was ever visible or left


async def test_a_failure_creating_the_incident_releases_the_alerts(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    await stack.add_alerts(3)
    service = stack.service()

    async def boom(_document: Document) -> ObjectId:
        msg = "database went away"
        raise RuntimeError(msg)

    monkeypatch.setattr(service._incidents, "insert", boom)
    summary = await service.run()
    assert summary.errors == 1
    assert summary.incidents_created == 0
    assert await stack.count(INCIDENT_ALERTS) == 0  # claimed alerts were released
    assert await stack.count(INCIDENTS) == 0
    monkeypatch.undo()
    assert (await stack.service().run()).incidents_created == 1  # a retry just works


async def test_an_attachment_to_an_incident_closed_meanwhile_is_undone(stack: Stack) -> None:
    await stack.add_alerts(2)
    service = stack.service()
    await service.run()
    incident = await stack.database[INCIDENTS].find_one({})
    assert incident is not None
    new_alert = (await stack.add_alerts(1))[0]
    # The plan was made while the incident was open ...
    stale = IncidentFacts(
        id=str(incident["_id"]),
        reference=str(incident["reference"]),
        status=IncidentStatus.INVESTIGATING,
        auto=True,
        ips=frozenset({IP}),
        users=frozenset(),
        first_alert_at=NOW - timedelta(hours=1),
        last_alert_at=NOW,
    )
    alert = await stack.database["alerts"].find_one({"_id": new_alert})
    assert alert is not None
    facts = alert_facts(alert)
    assert facts is not None
    # ... and the incident was closed before the plan was applied.
    await stack.database[INCIDENTS].update_one(
        {"_id": incident["_id"]}, {"$set": {"status": "closed", "closed_at": NOW}}
    )
    before = await stack.database[INCIDENTS].find_one({"_id": incident["_id"]})
    summary: dict[str, int] = dict.fromkeys(
        ("created", "attached", "reopened", "conflicts", "errors"), 0
    )
    att = Attachment(stale, [facts], {facts.id: Reason((("source_ip", IP),), "x", 0, "attached")})
    await service._attach(att, summary, NOW)
    assert summary["conflicts"] == 1
    assert summary["attached"] == 0
    assert await stack.count(INCIDENT_ALERTS, alert_id=new_alert) == 0  # link undone
    assert await stack.database[INCIDENTS].find_one({"_id": incident["_id"]}) == before


async def test_reopen_only_applies_to_the_status_that_was_read(stack: Stack) -> None:
    await stack.add_alerts(2)
    service = stack.service()
    await service.run()
    incident = await stack.database[INCIDENTS].find_one({})
    assert incident is not None
    # The incident is already 'investigating' (an analyst reopened it first): a planned
    # automatic reopen must not overwrite anything.
    new_alert = (await stack.add_alerts(1))[0]
    alert = await stack.database["alerts"].find_one({"_id": new_alert})
    assert alert is not None
    facts = alert_facts(alert)
    assert facts is not None
    facts_incident = IncidentFacts(
        id=str(incident["_id"]),
        reference=str(incident["reference"]),
        status=IncidentStatus.RESOLVED,
        auto=True,
        ips=frozenset({IP}),
        users=frozenset(),
        first_alert_at=NOW - timedelta(hours=1),
        last_alert_at=NOW,
        resolved_at=NOW - timedelta(minutes=5),
    )
    summary: dict[str, int] = dict.fromkeys(
        ("created", "attached", "reopened", "conflicts", "errors"), 0
    )
    att = Attachment(
        facts_incident, [facts], {facts.id: Reason((("source_ip", IP),), "x", 0, "attached")}, True
    )
    await service._attach(att, summary, NOW)
    assert summary["reopened"] == 0
    assert summary["attached"] == 1
    current = await stack.database[INCIDENTS].find_one({"_id": incident["_id"]})
    assert current is not None
    assert current["status"] == "open"  # untouched by the failed compare-and-set
