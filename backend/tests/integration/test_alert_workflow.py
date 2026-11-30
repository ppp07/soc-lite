"""Alert investigation lifecycle, RBAC, history, audit and detection compatibility."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API, Seeder

pytestmark = pytest.mark.mongo

CLOSE = {"status": "resolved", "resolution": "remediated"}


def url(alert_id: str, tail: str = "") -> str:
    return f"{API}/alerts/{alert_id}{tail}"


def history_kinds(client: TestClient, team: Team, alert_id: str) -> list[str]:
    response = client.get(url(alert_id, "/history"), headers=team.tokens["viewer"])
    assert response.status_code == 200, response.text
    return [e["kind"] for e in response.json()["items"]]


# --- RBAC ---------------------------------------------------------------------------------------
def test_unauthenticated_requests_are_rejected(db_client: TestClient, alert_ids: list[str]) -> None:
    a = alert_ids[0]
    assert db_client.post(url(a, "/acknowledge")).status_code == 401
    assert db_client.put(url(a, "/assignee"), json={"assignee_id": None}).status_code == 401
    assert db_client.get(url(a, "/history")).status_code == 401


@pytest.mark.parametrize(
    ("method", "tail", "body"),
    [
        ("post", "/acknowledge", None),
        ("post", "/status", CLOSE),
        ("post", "/reopen", {"reason": "again"}),
        ("put", "/assignee", {"assignee_id": None}),
        ("post", "/notes", {"text": "hello"}),
    ],
)
def test_viewer_cannot_modify_alerts(
    db_client: TestClient,
    team: Team,
    alert_ids: list[str],
    seed: Seeder,
    method: str,
    tail: str,
    body: dict[str, str | None] | None,
) -> None:
    response = db_client.request(
        method, url(alert_ids[0], tail), json=body, headers=team.tokens["viewer"]
    )
    assert response.status_code == 403
    assert history_kinds(db_client, team, alert_ids[0]) == []
    assert seed.audit(action="authz.denied", actor_id=team.ids["viewer"])


def test_viewer_can_read_alert_and_history(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    assert db_client.get(url(alert_ids[0]), headers=team.tokens["viewer"]).status_code == 200
    assert history_kinds(db_client, team, alert_ids[0]) == []


# --- acknowledge / assign -----------------------------------------------------------------------
def test_acknowledge_records_who_when_history_and_audit(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    a = alert_ids[0]
    response = db_client.post(url(a, "/acknowledge"), headers=team.tokens["analyst"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "acknowledged"
    assert body["acknowledged_by"] == "ann"
    assert body["acknowledged_at"]
    assert history_kinds(db_client, team, a) == ["acknowledged"]
    [entry] = seed.audit(action="alert.acknowledge")
    assert entry["actor_id"] == team.ids["analyst"]
    assert entry["target_id"] == a
    # Acknowledging twice is an invalid transition, not a silent no-op.
    again = db_client.post(url(a, "/acknowledge"), headers=team.tokens["analyst"])
    assert again.status_code == 409


def test_assignment_validates_assignee_and_is_idempotent(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    a, h = alert_ids[0], team.tokens["analyst"]
    ok = db_client.put(url(a, "/assignee"), json={"assignee_id": team.ids["analyst2"]}, headers=h)
    assert ok.status_code == 200, ok.text
    assert ok.json()["assignee"] == {"id": team.ids["analyst2"], "username": "bob"}
    # Same assignee again: no new history, no new audit.
    db_client.put(url(a, "/assignee"), json={"assignee_id": team.ids["analyst2"]}, headers=h)
    assert history_kinds(db_client, team, a) == ["assigned"]
    assert len(seed.audit(action="alert.assign")) == 1
    # Viewers, unknown users and malformed ids are not assignable.
    for bad in (team.ids["viewer"], "0" * 24, "nope", "$ne"):
        r = db_client.put(url(a, "/assignee"), json={"assignee_id": bad}, headers=h)
        assert r.status_code == 422, (bad, r.text)
    cleared = db_client.put(url(a, "/assignee"), json={"assignee_id": None}, headers=h)
    assert cleared.json()["assignee"] is None
    assert history_kinds(db_client, team, a) == ["unassigned", "assigned"]


def test_deactivated_user_cannot_be_assigned(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    patch = db_client.patch(
        f"{API}/users/{team.ids['analyst2']}",
        json={"is_active": False},
        headers=team.tokens["admin"],
    )
    assert patch.status_code == 200, patch.text
    r = db_client.put(
        url(alert_ids[0], "/assignee"),
        json={"assignee_id": team.ids["analyst2"]},
        headers=team.tokens["analyst"],
    )
    assert r.status_code == 422


def test_assignable_directory_lists_only_active_analysts_and_admins(
    db_client: TestClient, team: Team
) -> None:
    r = db_client.get(f"{API}/users/assignable", headers=team.tokens["analyst"])
    assert r.status_code == 200
    names = sorted(u["username"] for u in r.json()["items"])
    assert names == ["ann", "bob", "root"]
    assert all(set(u) == {"id", "username", "role"} for u in r.json()["items"])
    assert (
        db_client.get(f"{API}/users/assignable", headers=team.tokens["viewer"]).status_code == 403
    )


# --- transitions ------------------------------------------------------------------------------
def test_status_machine(db_client: TestClient, team: Team, alert_ids: list[str]) -> None:
    a, h = alert_ids[0], team.tokens["analyst"]

    def move(body: dict[str, str]) -> int:
        return db_client.post(url(a, "/status"), json=body, headers=h).status_code

    assert move({"status": "new"}) == 409  # nothing moves back to new
    assert move({"status": "in_progress"}) == 200
    assert move({"status": "acknowledged"}) == 409  # no going back
    assert move({"status": "bogus"}) == 422
    assert move(CLOSE) == 200
    assert move({"status": "in_progress"}) == 409  # closed: must use /reopen
    assert db_client.post(url(a, "/acknowledge"), headers=h).status_code == 409
    assert history_kinds(db_client, team, a) == ["status_changed", "status_changed"]


def test_closing_requires_resolution_and_other_requires_note(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    a, h = alert_ids[0], team.tokens["analyst"]
    for body in (
        {"status": "resolved"},
        {"status": "false_positive"},
        {"status": "in_progress", "resolution": "remediated"},
        {"status": "resolved", "resolution": "other"},
        {"status": "resolved", "resolution": "made_up"},
    ):
        assert db_client.post(url(a, "/status"), json=body, headers=h).status_code == 422, body
    ok = db_client.post(
        url(a, "/status"),
        json={"status": "false_positive", "resolution": "other", "note": "lab scanner"},
        headers=h,
    )
    assert ok.status_code == 200
    resolution = ok.json()["resolution"]
    assert resolution["reason"] == "other"
    assert resolution["note"] == "lab scanner"
    assert resolution["resolved_by"] == "ann"


def test_closed_alert_cannot_be_reassigned_until_reopened(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    a, h = alert_ids[0], team.tokens["analyst"]
    assert db_client.post(url(a, "/reopen"), json={"reason": "x"}, headers=h).status_code == 409
    db_client.post(url(a, "/status"), json=CLOSE, headers=h)
    assign = {"assignee_id": team.ids["analyst2"]}
    assert db_client.put(url(a, "/assignee"), json=assign, headers=h).status_code == 409
    reopened = db_client.post(url(a, "/reopen"), json={"reason": "new evidence"}, headers=h)
    assert reopened.status_code == 200
    assert reopened.json()["status"] == "in_progress"
    assert reopened.json()["resolution"] is None
    assert db_client.put(url(a, "/assignee"), json=assign, headers=h).status_code == 200
    assert history_kinds(db_client, team, a)[:2] == ["assigned", "reopened"]
    assert len(seed.audit(action="alert.reopen")) == 1


# --- notes and history ------------------------------------------------------------------------
def test_notes_are_stored_ordered_and_validated(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    a, h = alert_ids[0], team.tokens["analyst"]
    first = db_client.post(url(a, "/notes"), json={"text": "  checked auth.log\x00 "}, headers=h)
    assert first.status_code == 201, first.text
    assert first.json()["text"] == "checked auth.log"
    db_client.post(url(a, "/notes"), json={"text": "second"}, headers=team.tokens["analyst2"])
    items = db_client.get(url(a, "/history"), headers=h).json()["items"]
    assert [i["text"] for i in items] == ["second", "checked auth.log"]  # newest first
    assert [i["actor_username"] for i in items] == ["bob", "ann"]
    for bad in ({"text": ""}, {"text": "   "}, {"text": "x" * 4001}, {"text": "a", "extra": 1}):
        assert db_client.post(url(a, "/notes"), json=bad, headers=h).status_code == 422
    # Audit keeps the fact, never the content.
    entries = seed.audit(action="alert.note_add")
    assert len(entries) == 2
    assert all("second" not in str(e) and "checked" not in str(e) for e in entries)


def test_history_pagination(db_client: TestClient, team: Team, alert_ids: list[str]) -> None:
    a, h = alert_ids[0], team.tokens["analyst"]
    for i in range(5):
        db_client.post(url(a, "/notes"), json={"text": f"n{i}"}, headers=h)
    first = db_client.get(url(a, "/history?limit=2"), headers=h).json()
    assert [i["text"] for i in first["items"]] == ["n4", "n3"]
    second = db_client.get(url(a, f"/history?limit=2&cursor={first['next_cursor']}"), headers=h)
    assert [i["text"] for i in second.json()["items"]] == ["n2", "n1"]
    assert db_client.get(url(a, "/history?cursor=garbage"), headers=h).status_code == 422


def test_unknown_and_malformed_alert_ids_are_404(db_client: TestClient, team: Team) -> None:
    h = team.tokens["analyst"]
    for bad in ("0" * 24, "short", "%7B%22%24ne%22%3A1%7D"):
        assert db_client.post(url(bad, "/acknowledge"), headers=h).status_code == 404, bad
        assert db_client.get(url(bad, "/history"), headers=h).status_code == 404, bad


# --- filters ----------------------------------------------------------------------------------
def test_filters_by_status_assignee_and_date(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    h = team.tokens["analyst"]
    a, b = alert_ids[0], alert_ids[1]
    db_client.put(url(a, "/assignee"), json={"assignee_id": team.ids["analyst2"]}, headers=h)
    db_client.post(url(b, "/status"), json=CLOSE, headers=h)

    def ids(query: str) -> set[str]:
        r = db_client.get(f"{API}/alerts?{query}", headers=h)
        assert r.status_code == 200, r.text
        return {i["id"] for i in r.json()["items"]}

    assert a in ids(f"assignee={team.ids['analyst2']}")
    assert a not in ids(f"assignee={team.ids['analyst']}")
    assert a not in ids("assignee=unassigned")
    assert b in ids("assignee=unassigned")
    assert ids("status=resolved") == {b}
    assert a in ids("status=new&status=acknowledged")
    assert b not in ids("status=new")
    now = datetime.now(UTC)
    future = (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert ids(f"from={future}") == set()
    assert {a, b} <= ids(f"from={(now - timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ')}")


@pytest.mark.parametrize(
    "query",
    ["assignee[$ne]=x", "assignee=%7B%22%24ne%22%3Anull%7D", "assignee=.*", "status[$ne]=new"],
)
def test_filters_reject_injection_shapes(db_client: TestClient, team: Team, query: str) -> None:
    r = db_client.get(f"{API}/alerts?{query}", headers=team.tokens["viewer"])
    assert r.status_code == 422, r.text


# --- detection compatibility ------------------------------------------------------------------
def test_workflow_does_not_disturb_detection_or_dedup(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    a, h = alert_ids[0], team.tokens["analyst"]
    before = db_client.get(url(a), headers=h).json()
    db_client.post(url(a, "/status"), json=CLOSE, headers=h)
    run = db_client.post(f"{API}/detection/run", headers=team.tokens["admin"]).json()
    assert run["alerts_created"] == 0  # same windows: still deduplicated
    assert run["alerts_suppressed"] >= 1  # the closed alert is not re-raised
    after = db_client.get(url(a), headers=h).json()
    for field in ("count", "evidence_event_ids", "first_seen", "last_seen", "severity", "entities"):
        assert after[field] == before[field], field
    assert len(after["evidence"]) == len(before["evidence"])
    raw = seed.raw_alert(a)
    assert raw["fingerprint"]
    assert "fingerprint" not in after
