"""Regression tests for the Day 7 review findings on incidents."""

from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import pytest
from bson import ObjectId
from fastapi.testclient import TestClient
from pymongo.asynchronous.database import AsyncDatabase

from app.common.context import ActionContext
from app.core.config import Settings
from app.core.errors import ConflictError
from app.db.client import Document, create_client
from app.db.indexes import ACTIVITY, ALERTS, INCIDENT_ALERTS, INCIDENTS, ensure_indexes
from app.modules.activity.repository import ActivityRepository
from app.modules.activity.service import ActivityService
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository
from app.modules.detection.service import AlertsService
from app.modules.events.repository import EventsRepository
from app.modules.events.service import EventsService
from app.modules.incidents.links import IncidentLinks
from app.modules.incidents.repository import IncidentsRepository
from app.modules.incidents.schemas import (
    IncidentCreate,
    IncidentDetail,
    LinkAlertsRequest,
)
from app.modules.incidents.service import IncidentsService
from app.modules.users.repository import UsersRepository
from app.modules.users.schemas import Role, UserRecord
from app.modules.users.service import UsersService
from tests.integration.conftest import Team
from tests.integration.helpers import API, Seeder

pytestmark = pytest.mark.mongo
NOW = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
RESOLUTION = {"type": "remediated", "summary": "Source IP blocked at the upstream firewall"}


# --- cap and accurate counts (HTTP) -----------------------------------------------------------
def test_link_cap_is_enforced_and_leaves_nothing_behind(
    db_client: TestClient,
    team: Team,
    alert_ids: list[str],
    monkeypatch: pytest.MonkeyPatch,
    seed: Seeder,
) -> None:
    monkeypatch.setattr("app.modules.incidents.service.MAX_ALERTS_PER_INCIDENT", 1)
    h = team.tokens["analyst"]
    created = db_client.post(
        f"{API}/incidents", json={"title": "Capped case", "alert_ids": [alert_ids[0]]}, headers=h
    ).json()
    over = db_client.post(
        f"{API}/incidents/{created['id']}/alerts", json={"alert_ids": [alert_ids[1]]}, headers=h
    )
    assert over.status_code == 409
    assert "at most 1" in over.json()["detail"]
    assert seed.link_count(created["id"]) == 1
    detail = db_client.get(f"{API}/incidents/{created['id']}", headers=h).json()
    assert detail["alert_count"] == len(detail["alerts"]) == 1
    # The alert that was refused is still free to join another incident.
    other = db_client.post(
        f"{API}/incidents", json={"title": "Other case", "alert_ids": [alert_ids[1]]}, headers=h
    )
    assert other.status_code == 201


def test_incident_over_the_view_limit_reports_its_true_alert_count(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    h = team.tokens["analyst"]
    created = db_client.post(f"{API}/incidents", json={"title": "Huge legacy case"}, headers=h)
    incident_id = created.json()["id"]
    seed.add_links(incident_id, 502)  # more than the detail view can list
    detail = db_client.get(f"{API}/incidents/{incident_id}", headers=h).json()
    listing = db_client.get(f"{API}/incidents", headers=h).json()["items"][0]
    assert detail["alert_count"] == 502  # never the length of a truncated page
    assert listing["alert_count"] == detail["alert_count"]


# --- reopen authorization and audit ------------------------------------------------------------
def test_closed_incident_authorization_precedes_validation_and_is_audited(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    h = team.tokens["analyst"]
    iid = db_client.post(
        f"{API}/incidents", json={"title": "Closed case", "alert_ids": [alert_ids[0]]}, headers=h
    ).json()["id"]
    base = f"{API}/incidents/{iid}/status"
    db_client.post(base, json={"status": "resolved", "resolution": RESOLUTION}, headers=h)
    db_client.post(base, json={"status": "closed", "note": "done"}, headers=h)

    # No note, wrong target, valid reopen: an analyst always gets 403, never a 422/409 hint.
    attempts = [
        {"status": "investigating"},
        {"status": "investigating", "note": "reason"},
        {"status": "contained"},
        {"status": "closed", "note": "again"},
    ]
    for body in attempts:
        assert db_client.post(base, json=body, headers=h).status_code == 403, body
    denied = seed.audit(action="authz.denied", actor_id=team.ids["analyst"], target_id=iid)
    assert len(denied) == len(attempts)
    assert all(d["outcome"] == "denied" and d["actor_role"] == "analyst" for d in denied)
    assert all(d["details"]["operation"] == "reopen_closed_incident" for d in denied)
    assert db_client.get(f"{API}/incidents/{iid}", headers=h).json()["status"] == "closed"

    # An admin is not denied: a missing reason is a validation error and writes no denial.
    admin = team.tokens["admin"]
    assert db_client.post(base, json={"status": "investigating"}, headers=admin).status_code == 422
    assert len(seed.audit(action="authz.denied", target_id=iid)) == len(attempts)
    ok = db_client.post(base, json={"status": "investigating", "note": "new IOC"}, headers=admin)
    assert ok.status_code == 200
    assert seed.audit(action="incident.reopen", actor_id=team.ids["admin"], target_id=iid)


# --- closed-incident guards under a concurrent close (service level) -----------------------------
@dataclass
class Stack:
    database: AsyncDatabase[Document]
    service: IncidentsService
    racing: IncidentsService  # closes the incident right after each guarded write


class ClosingRepository(IncidentsRepository):
    """Another analyst closes the incident between the caller's write and the guard."""

    async def touch_unless_closed(self, incident_id: ObjectId, now: datetime) -> bool:
        await self._collection.update_one({"_id": incident_id}, {"$set": {"status": "closed"}})
        return await super().touch_unless_closed(incident_id, now)


def build(database: AsyncDatabase[Document], repository: IncidentsRepository) -> IncidentsService:
    audit = AuditService(AuditRepository(database))
    return IncidentsService(
        repository,
        IncidentLinks(database),
        AlertsService(
            AlertsRepository(database),
            EventsService(EventsRepository(database)),
            IncidentLinks(database),
        ),
        UsersService(UsersRepository(database), audit),
        ActivityService(ActivityRepository(database)),
        audit,
    )


@pytest.fixture
async def stack(db_settings: Settings) -> AsyncIterator[Stack]:
    client = create_client(db_settings)
    try:
        database = client[db_settings.mongodb_db]
        await ensure_indexes(database, db_settings)
        yield Stack(
            database,
            build(database, IncidentsRepository(database)),
            build(database, ClosingRepository(database)),
        )
    finally:
        await client.close()


def ctx() -> ActionContext:
    actor = UserRecord(
        id="507f1f77bcf86cd799439011",
        email="a@example.com",
        username="ann",
        password_hash="x",
        role=Role.ANALYST,
        is_active=True,
        created_at=NOW,
    )
    return ActionContext(actor)


async def alert(database: AsyncDatabase[Document], n: int) -> str:
    doc: Document = {
        "rule_key": "auth.brute_force",
        "rule_name": "Brute force",
        "title": f"Alert {n}",
        "description": "d",
        "severity": "high",
        "severity_rank": 3,
        "severity_reason": "r",
        "status": "new",
        "fingerprint": f"fp-{n}",
        "first_seen": NOW,
        "last_seen": NOW,
        "count": 1,
        "entities": {"ips": [], "users": []},
        "mitre": [],
        "evidence_event_ids": [],
        "created_at": NOW,
        "updated_at": NOW,
    }
    return str((await database[ALERTS].insert_one(doc)).inserted_id)


async def open_incident(s: Stack, n_alerts: int = 2) -> tuple[IncidentDetail, list[str]]:
    ids = [await alert(s.database, i) for i in range(n_alerts + 1)]
    created = await s.service.create(
        IncidentCreate.model_validate({"title": "Race case", "alert_ids": ids[:n_alerts]}), ctx()
    )
    return created, ids


async def links_of(s: Stack, incident_id: str) -> int:
    return await s.database[INCIDENT_ALERTS].count_documents({"incident_id": ObjectId(incident_id)})


async def entries(s: Stack, incident_id: str, kind: str) -> int:
    return await s.database[ACTIVITY].count_documents(
        {"target_id": ObjectId(incident_id), "kind": kind}
    )


@pytest.mark.anyio
async def test_link_during_a_concurrent_close_is_undone(stack: Stack) -> None:
    created, ids = await open_incident(stack)
    with pytest.raises(ConflictError, match="closed"):
        await stack.racing.link_alerts(
            created.id, LinkAlertsRequest.model_validate({"alert_ids": [ids[2]]}), ctx()
        )
    assert await links_of(stack, created.id) == 2  # the late link did not survive
    assert await entries(stack, created.id, "alert_linked") == 0
    # The refused alert is not stuck to the closed incident.
    free = await stack.database[INCIDENT_ALERTS].count_documents({"alert_id": ObjectId(ids[2])})
    assert free == 0


@pytest.mark.anyio
async def test_unlink_during_a_concurrent_close_is_restored(stack: Stack) -> None:
    created, ids = await open_incident(stack)
    with pytest.raises(ConflictError, match="closed"):
        await stack.racing.unlink_alert(created.id, ids[0], ctx())
    assert await links_of(stack, created.id) == 2  # the closed incident keeps its alerts
    assert await entries(stack, created.id, "alert_unlinked") == 0


@pytest.mark.anyio
async def test_note_during_a_concurrent_close_is_discarded(stack: Stack) -> None:
    from app.modules.activity.schemas import NoteIn

    created, _ = await open_incident(stack)
    with pytest.raises(ConflictError, match="closed"):
        await stack.racing.add_note(created.id, NoteIn(text="too late"), ctx())
    assert await entries(stack, created.id, "note") == 0


@pytest.mark.anyio
async def test_writes_succeed_normally_while_the_incident_is_open(stack: Stack) -> None:
    from app.modules.activity.schemas import NoteIn

    created, ids = await open_incident(stack)
    await stack.service.add_note(created.id, NoteIn(text="fine"), ctx())
    await stack.service.link_alerts(
        created.id, LinkAlertsRequest.model_validate({"alert_ids": [ids[2]]}), ctx()
    )
    await stack.service.unlink_alert(created.id, ids[0], ctx())
    assert await entries(stack, created.id, "note") == 1
    assert await links_of(stack, created.id) == 2
    doc: Any = await stack.database[INCIDENTS].find_one({"_id": ObjectId(created.id)})
    assert doc["status"] == "open"
