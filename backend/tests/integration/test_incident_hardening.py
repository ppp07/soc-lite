"""Regression tests for the Day 7 review findings on incidents."""

from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import anyio
import pytest
from bson import ObjectId
from fastapi.testclient import TestClient
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import PyMongoError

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
        "window_seconds": 300,
        "rule_params": {},
        "details": {},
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


# --- create is all-or-nothing whatever fails ------------------------------------------------------
class FailingActivity(ActivityService):
    """Fails the n-th activity write, as a database outage would."""

    def __init__(self, database: AsyncDatabase[Document], fail_on: int) -> None:
        super().__init__(ActivityRepository(database))
        self.calls = 0
        self.fail_on = fail_on

    async def record(self, *args: Any, **kwargs: Any) -> Any:
        self.calls += 1
        if self.calls == self.fail_on:
            raise PyMongoError("simulated outage")
        return await super().record(*args, **kwargs)


@pytest.mark.anyio
@pytest.mark.parametrize("fail_on", [1, 2, 3])  # the incident entry, then each alert entry
async def test_failed_create_leaves_nothing_behind(stack: Stack, fail_on: int) -> None:
    ids = [await alert(stack.database, i) for i in range(2)]
    service = build(stack.database, IncidentsRepository(stack.database))
    service._activity = FailingActivity(stack.database, fail_on)
    with pytest.raises(PyMongoError):
        await service.create(
            IncidentCreate.model_validate({"title": "Doomed case", "alert_ids": ids}), ctx()
        )
    assert await stack.database[INCIDENTS].count_documents({}) == 0
    assert await stack.database[INCIDENT_ALERTS].count_documents({}) == 0
    assert await stack.database[ACTIVITY].count_documents({}) == 0
    # The alerts are free again: retrying works instead of failing with "already linked".
    retry = await stack.service.create(
        IncidentCreate.model_validate({"title": "Retry", "alert_ids": ids}), ctx()
    )
    assert retry.alert_count == 2


@pytest.mark.anyio
async def test_failure_while_reading_the_result_also_rolls_back(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = [await alert(stack.database, 0)]

    async def broken(*_args: Any) -> Any:
        raise PyMongoError("read failed")

    monkeypatch.setattr(stack.service, "_detail", broken)
    with pytest.raises(PyMongoError):
        await stack.service.create(
            IncidentCreate.model_validate({"title": "Unreadable", "alert_ids": ids}), ctx()
        )
    assert await stack.database[INCIDENTS].count_documents({}) == 0
    assert await stack.database[INCIDENT_ALERTS].count_documents({}) == 0


# --- same-millisecond requests cannot undo each other ---------------------------------------------
@pytest.mark.anyio
async def test_conflicting_request_in_the_same_millisecond_keeps_the_winners_links(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    created, ids = await open_incident(stack, n_alerts=1)
    frozen = datetime(2026, 11, 30, 9, 0, 0, 123000, tzinfo=UTC)

    class FrozenClock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> "FrozenClock":
            return cls.fromtimestamp(frozen.timestamp(), tz)

    monkeypatch.setattr("app.modules.incidents.links.datetime", FrozenClock)
    links = IncidentLinks(stack.database)
    oid = ObjectId(created.id)
    # Request A wins: links the spare alert at the frozen instant.
    await links.link_many(oid, "INC-0001", [ObjectId(ids[1])], linked_by="a", max_total=500)
    # Request B, same millisecond, retries the same alert plus the first (already linked).
    with pytest.raises(ConflictError):
        await links.link_many(
            oid, "INC-0001", [ObjectId(ids[1]), ObjectId(ids[0])], linked_by="b", max_total=500
        )
    remaining = await stack.database[INCIDENT_ALERTS].count_documents({"incident_id": oid})
    assert remaining == 2  # A's link survived B's rollback


# --- malformed bodies are rejected by parsing before the closed-incident check ----------------
def test_malformed_body_on_a_closed_incident_is_a_parse_error_not_a_denial(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    h = team.tokens["analyst"]
    iid = db_client.post(
        f"{API}/incidents", json={"title": "Closed case", "alert_ids": [alert_ids[0]]}, headers=h
    ).json()["id"]
    base = f"{API}/incidents/{iid}/status"
    db_client.post(base, json={"status": "resolved", "resolution": RESOLUTION}, headers=h)
    db_client.post(base, json={"status": "closed", "note": "done"}, headers=h)
    # Documented behaviour: schema validation runs first (422, nothing reaches the service).
    assert db_client.post(base, json={"status": "resolved"}, headers=h).status_code == 422
    assert seed.audit(action="authz.denied", target_id=iid) == []
    # A well-formed request is refused and audited.
    assert db_client.post(base, json={"status": "investigating"}, headers=h).status_code == 403
    assert len(seed.audit(action="authz.denied", target_id=iid)) == 1


# --- concurrent assignment and edits are compare-and-set ------------------------------------------
async def analyst(database: AsyncDatabase[Document], name: str) -> UserRecord:
    return await UsersRepository(database).create(
        email=f"{name}@example.com", username=name, password_hash="x", role=Role.ANALYST
    )


class RacingAlerts(AlertsRepository):
    """Another analyst assigns the alert to `other` just before our write lands."""

    def __init__(self, database: AsyncDatabase[Document], other: UserRecord) -> None:
        super().__init__(database)
        self.other = other

    async def set_assignee(
        self, alert_id: ObjectId, expected_assignee: str | None, changes: Document
    ) -> bool:
        await self._collection.update_one(
            {"_id": alert_id},
            {"$set": {"assignee_id": self.other.id, "assignee_username": self.other.username}},
        )
        return await super().set_assignee(alert_id, expected_assignee, changes)


def alert_workflow(database: AsyncDatabase[Document], alerts: AlertsRepository) -> Any:
    from app.modules.detection.workflow import AlertWorkflowService

    audit = AuditService(AuditRepository(database))
    reader = AlertsService(
        AlertsRepository(database),
        EventsService(EventsRepository(database)),
        IncidentLinks(database),
    )
    users = UsersService(UsersRepository(database), audit)
    return AlertWorkflowService(
        alerts, reader, users, ActivityService(ActivityRepository(database)), audit
    )


@pytest.mark.anyio
async def test_concurrent_alert_assignment_is_a_conflict_not_a_silent_overwrite(
    stack: Stack,
) -> None:
    from app.modules.detection.schemas import AssignRequest as AlertAssign

    x, y = await analyst(stack.database, "xavier"), await analyst(stack.database, "yasmin")
    alert_id = await alert(stack.database, 0)
    racing = alert_workflow(stack.database, RacingAlerts(stack.database, other=y))
    with pytest.raises(ConflictError, match="reassigned"):
        await racing.assign(alert_id, AlertAssign(assignee_id=x.id), ctx())
    doc: Any = await stack.database[ALERTS].find_one({"_id": ObjectId(alert_id)})
    assert doc["assignee_id"] == y.id  # the other analyst's choice stands
    assert await entries(stack, alert_id, "assigned") == 0  # no false history entry
    # Without a race, the same request succeeds.
    plain = alert_workflow(stack.database, AlertsRepository(stack.database))
    second = await analyst(stack.database, "zoe")
    other_alert = await alert(stack.database, 1)
    result = await plain.assign(other_alert, AlertAssign(assignee_id=second.id), ctx())
    assert result.assignee is not None
    assert result.assignee.username == "zoe"


class RacingIncidents(IncidentsRepository):
    """Another analyst writes `meanwhile` to the incident just before our compare-and-set."""

    def __init__(self, database: AsyncDatabase[Document], meanwhile: Document) -> None:
        super().__init__(database)
        self.meanwhile = meanwhile

    async def update_unless_closed(
        self, incident_id: ObjectId, expected: Document, changes: Document
    ) -> bool:
        await self._collection.update_one({"_id": incident_id}, {"$set": self.meanwhile})
        return await super().update_unless_closed(incident_id, expected, changes)


@pytest.mark.anyio
async def test_concurrent_incident_assignment_is_a_conflict(stack: Stack) -> None:
    from app.modules.incidents.schemas import AssignRequest as IncidentAssign

    x, y = await analyst(stack.database, "xavier"), await analyst(stack.database, "yasmin")
    created, _ = await open_incident(stack, n_alerts=0)
    racing = build(
        stack.database,
        RacingIncidents(stack.database, {"assignee_id": y.id, "assignee_username": y.username}),
    )
    with pytest.raises(ConflictError, match="reassigned"):
        await racing.assign(created.id, IncidentAssign(assignee_id=x.id), ctx())
    doc: Any = await stack.database[INCIDENTS].find_one({"_id": ObjectId(created.id)})
    assert doc["assignee_id"] == y.id
    assert await entries(stack, created.id, "assigned") == 0


@pytest.mark.anyio
async def test_concurrent_edit_of_the_same_field_is_a_conflict(stack: Stack) -> None:
    from app.modules.incidents.schemas import IncidentUpdate

    created, _ = await open_incident(stack, n_alerts=0)
    racing = build(stack.database, RacingIncidents(stack.database, {"priority": "p1"}))
    with pytest.raises(ConflictError, match="changed these fields"):
        await racing.update(created.id, IncidentUpdate(priority="p4"), ctx())  # type: ignore[arg-type]
    doc: Any = await stack.database[INCIDENTS].find_one({"_id": ObjectId(created.id)})
    assert doc["priority"] == "p1"  # the other analyst's edit is not overwritten
    assert await entries(stack, created.id, "updated") == 0


@pytest.mark.anyio
async def test_concurrent_edit_of_a_different_field_still_succeeds(stack: Stack) -> None:
    from app.modules.incidents.schemas import IncidentUpdate

    created, _ = await open_incident(stack, n_alerts=0)
    racing = build(stack.database, RacingIncidents(stack.database, {"title": "Renamed by B"}))
    result = await racing.update(created.id, IncidentUpdate(priority="p4"), ctx())  # type: ignore[arg-type]
    assert result.priority == "p4"
    assert result.title == "Renamed by B"  # both edits kept


# --- link and unlink are all-or-nothing whatever fails --------------------------------------------
async def all_entries(s: Stack) -> int:
    return await s.database[ACTIVITY].count_documents({})


@pytest.mark.anyio
@pytest.mark.parametrize("fail_on", [1, 2, 3])  # the incident entry, then each alert entry
async def test_failed_link_leaves_nothing_behind(stack: Stack, fail_on: int) -> None:
    created, ids = await open_incident(stack, n_alerts=1)
    extra = await alert(stack.database, 99)
    before = await all_entries(stack)
    service = build(stack.database, IncidentsRepository(stack.database))
    service._activity = FailingActivity(stack.database, fail_on)
    with pytest.raises(PyMongoError):
        await service.link_alerts(
            created.id, LinkAlertsRequest.model_validate({"alert_ids": [ids[1], extra]}), ctx()
        )
    assert await links_of(stack, created.id) == 1  # only the original link remains
    assert await all_entries(stack) == before  # no partial history
    # The alerts are free: a retry succeeds rather than reporting "already linked".
    retried = await stack.service.link_alerts(
        created.id, LinkAlertsRequest.model_validate({"alert_ids": [ids[1], extra]}), ctx()
    )
    assert retried.alert_count == 3


@pytest.mark.anyio
async def test_failure_reading_the_result_after_link_rolls_back(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    created, ids = await open_incident(stack, n_alerts=1)
    before = await all_entries(stack)

    async def broken(*_args: Any) -> Any:
        raise PyMongoError("read failed")

    monkeypatch.setattr(stack.service, "_detail", broken)
    with pytest.raises(PyMongoError):
        await stack.service.link_alerts(
            created.id, LinkAlertsRequest.model_validate({"alert_ids": [ids[1]]}), ctx()
        )
    assert await links_of(stack, created.id) == 1
    assert await all_entries(stack) == before


@pytest.mark.anyio
@pytest.mark.parametrize("fail_on", [1, 2])  # the incident entry, then the alert entry
async def test_failed_unlink_restores_the_link(stack: Stack, fail_on: int) -> None:
    created, ids = await open_incident(stack, n_alerts=2)
    before = await all_entries(stack)
    service = build(stack.database, IncidentsRepository(stack.database))
    service._activity = FailingActivity(stack.database, fail_on)
    with pytest.raises(PyMongoError):
        await service.unlink_alert(created.id, ids[0], ctx())
    assert await links_of(stack, created.id) == 2  # the link is back
    assert await all_entries(stack) == before
    # And unlinking works on retry.
    retried = await stack.service.unlink_alert(created.id, ids[0], ctx())
    assert retried.alert_count == 1


# --- cleanup survives cancellation and failing steps ----------------------------------------------
class BlockingActivity(ActivityService):
    """Hangs on the n-th activity write, like a request stuck on a slow database."""

    def __init__(self, database: AsyncDatabase[Document], block_on: int) -> None:
        super().__init__(ActivityRepository(database))
        self.calls = 0
        self.block_on = block_on

    async def record(self, *args: Any, **kwargs: Any) -> Any:
        self.calls += 1
        if self.calls == self.block_on:
            await anyio.sleep_forever()
        return await super().record(*args, **kwargs)


@pytest.mark.anyio
async def test_cancelled_create_still_finishes_its_cleanup(stack: Stack) -> None:
    ids = [await alert(stack.database, i) for i in range(2)]
    service = build(stack.database, IncidentsRepository(stack.database))
    service._activity = BlockingActivity(stack.database, block_on=2)
    with anyio.move_on_after(0.3) as scope:  # cancels the request mid-way
        await service.create(
            IncidentCreate.model_validate({"title": "Cancelled case", "alert_ids": ids}), ctx()
        )
    assert scope.cancelled_caught
    assert await stack.database[INCIDENTS].count_documents({}) == 0
    assert await stack.database[INCIDENT_ALERTS].count_documents({}) == 0
    assert await stack.database[ACTIVITY].count_documents({}) == 0


@pytest.mark.anyio
async def test_cancelled_link_still_finishes_its_cleanup(stack: Stack) -> None:
    created, ids = await open_incident(stack, n_alerts=1)
    before = await all_entries(stack)
    service = build(stack.database, IncidentsRepository(stack.database))
    service._activity = BlockingActivity(stack.database, block_on=2)
    with anyio.move_on_after(0.3) as scope:
        await service.link_alerts(
            created.id, LinkAlertsRequest.model_validate({"alert_ids": [ids[1]]}), ctx()
        )
    assert scope.cancelled_caught
    assert await links_of(stack, created.id) == 1
    assert await all_entries(stack) == before


@pytest.mark.anyio
async def test_one_failing_cleanup_step_neither_skips_the_rest_nor_hides_the_error(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = [await alert(stack.database, 0)]
    service = build(stack.database, IncidentsRepository(stack.database))
    service._activity = FailingActivity(stack.database, fail_on=2)
    original = service._activity.discard

    async def broken_discard(entry_id: str) -> None:
        await original(entry_id)
        raise PyMongoError("cleanup step failed")

    monkeypatch.setattr(service._activity, "discard", broken_discard)
    # The caller still sees the ORIGINAL failure, not the cleanup's...
    with pytest.raises(PyMongoError, match="simulated outage"):
        await service.create(
            IncidentCreate.model_validate({"title": "Doomed", "alert_ids": ids}), ctx()
        )
    # ...and the failing discard did not stop links and the incident from being removed.
    assert await stack.database[INCIDENTS].count_documents({}) == 0
    assert await stack.database[INCIDENT_ALERTS].count_documents({}) == 0
