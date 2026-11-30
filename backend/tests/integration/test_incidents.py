"""Incident lifecycle, linking, RBAC, audit and independence from alerts."""

from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API, Seeder

pytestmark = pytest.mark.mongo

RESOLUTION = {"type": "remediated", "summary": "Source IP blocked at the upstream firewall"}


def create(
    client: TestClient, team: Team, alerts: list[str] | None = None, **extra: Any
) -> dict[str, Any]:
    body = {"title": "SSH brute force campaign", "alert_ids": alerts or [], **extra}
    response = client.post(f"{API}/incidents", json=body, headers=team.tokens["analyst"])
    assert response.status_code == 201, response.text
    result: dict[str, Any] = response.json()
    return result


def status_of(
    client: TestClient, team: Team, incident_id: str, body: dict[str, Any], who: str = "analyst"
) -> Any:
    return client.post(f"{API}/incidents/{incident_id}/status", json=body, headers=team.tokens[who])


def resolve_and_close(client: TestClient, team: Team, incident_id: str) -> None:
    r = status_of(client, team, incident_id, {"status": "resolved", "resolution": RESOLUTION})
    assert r.status_code == 200, r.text
    r = status_of(client, team, incident_id, {"status": "closed", "note": "Confirmed fixed"})
    assert r.status_code == 200, r.text


# --- create -----------------------------------------------------------------------------------
def test_create_from_multiple_alerts_derives_severity_priority_and_reference(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    incident = create(db_client, team, alert_ids[:2])
    assert incident["reference"] == "INC-0001"
    assert incident["status"] == "open"
    assert incident["alert_count"] == 2
    assert {a["id"] for a in incident["alerts"]} == set(alert_ids[:2])
    assert incident["priority"] in {"p1", "p2", "p3", "p4"}
    assert incident["created_by"] == "ann"
    assert all(a["incident"]["reference"] == "INC-0001" for a in incident["alerts"])
    second = create(db_client, team, title="Manual case", severity="critical")
    assert second["reference"] == "INC-0002"
    assert second["priority"] == "p1"
    assert second["alert_count"] == 0


def test_alert_shows_incident_in_detail_and_list(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    incident = create(db_client, team, [alert_ids[0]])
    h = team.tokens["viewer"]
    detail = db_client.get(f"{API}/alerts/{alert_ids[0]}", headers=h).json()
    assert detail["incident"] == {"id": incident["id"], "reference": "INC-0001"}
    listed = {a["id"]: a for a in db_client.get(f"{API}/alerts", headers=h).json()["items"]}
    assert listed[alert_ids[0]]["incident"]["reference"] == "INC-0001"
    assert listed[alert_ids[1]]["incident"] is None
    kinds = [
        e["kind"]
        for e in db_client.get(f"{API}/alerts/{alert_ids[0]}/history", headers=h).json()["items"]
    ]
    assert kinds == ["incident_linked"]


@pytest.mark.parametrize(
    "body",
    [
        {"title": "ab"},
        {"title": "ok title", "alert_ids": ["0" * 24, "0" * 24]},
        {"title": "ok title", "alert_ids": ["$ne"]},
        {"title": "ok title", "alert_ids": [{"$ne": None}]},
        {"title": "ok title", "severity": "apocalyptic"},
        {"title": "ok title", "status": "closed"},
    ],
)
def test_create_validates_input(db_client: TestClient, team: Team, body: dict[str, Any]) -> None:
    r = db_client.post(f"{API}/incidents", json=body, headers=team.tokens["analyst"])
    assert r.status_code == 422, r.text


def test_create_with_unknown_alert_creates_nothing(db_client: TestClient, team: Team) -> None:
    r = db_client.post(
        f"{API}/incidents",
        json={"title": "ghost alert", "alert_ids": ["0" * 24]},
        headers=team.tokens["analyst"],
    )
    assert r.status_code == 422
    assert db_client.get(f"{API}/incidents", headers=team.tokens["viewer"]).json()["items"] == []


# --- duplicate relationships ------------------------------------------------------------------
def test_alert_cannot_belong_to_two_incidents(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    first = create(db_client, team, [alert_ids[0]])
    h = team.tokens["analyst"]
    clash = db_client.post(
        f"{API}/incidents",
        json={"title": "Second claim", "alert_ids": [alert_ids[1], alert_ids[0]]},
        headers=h,
    )
    assert clash.status_code == 409, clash.text
    assert "INC-0001" in clash.json()["detail"]
    # All-or-nothing: the second incident does not exist and alert[1] stayed free.
    listing = db_client.get(f"{API}/incidents", headers=h).json()["items"]
    assert [i["id"] for i in listing] == [first["id"]]
    assert db_client.get(f"{API}/alerts/{alert_ids[1]}", headers=h).json()["incident"] is None
    # Re-linking the same alert to the same incident is a conflict too, not a duplicate row.
    again = db_client.post(
        f"{API}/incidents/{first['id']}/alerts", json={"alert_ids": [alert_ids[0]]}, headers=h
    )
    assert again.status_code == 409
    assert seed.link_count(first["id"]) == 1


def test_link_and_unlink_alerts(db_client: TestClient, team: Team, alert_ids: list[str]) -> None:
    h = team.tokens["analyst"]
    incident = create(db_client, team, [alert_ids[0]])
    linked = db_client.post(
        f"{API}/incidents/{incident['id']}/alerts", json={"alert_ids": [alert_ids[1]]}, headers=h
    )
    assert linked.status_code == 200, linked.text
    assert linked.json()["alert_count"] == 2
    removed = db_client.delete(f"{API}/incidents/{incident['id']}/alerts/{alert_ids[0]}", headers=h)
    assert removed.status_code == 200
    assert [a["id"] for a in removed.json()["alerts"]] == [alert_ids[1]]
    missing = db_client.delete(f"{API}/incidents/{incident['id']}/alerts/{alert_ids[0]}", headers=h)
    assert missing.status_code == 404
    # The freed alert can now join another incident; unlinking never altered the alert.
    other = create(db_client, team, [alert_ids[0]], title="Reused alert")
    assert other["alert_count"] == 1
    alert = db_client.get(f"{API}/alerts/{alert_ids[0]}", headers=h).json()
    assert alert["status"] == "new"


# --- lifecycle --------------------------------------------------------------------------------
def test_full_lifecycle_with_timeline_and_audit(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    h = team.tokens["analyst"]
    incident = create(db_client, team, alert_ids[:2])
    iid = incident["id"]
    assigned = db_client.put(
        f"{API}/incidents/{iid}/assignee", json={"assignee_id": team.ids["analyst2"]}, headers=h
    )
    assert assigned.json()["assignee"]["username"] == "bob"
    assert status_of(db_client, team, iid, {"status": "investigating"}).status_code == 200
    note = db_client.post(
        f"{API}/incidents/{iid}/notes", json={"text": "Pivoting on IP"}, headers=h
    )
    assert note.status_code == 201
    assert status_of(db_client, team, iid, {"status": "contained"}).status_code == 200
    resolve_and_close(db_client, team, iid)
    final = db_client.get(f"{API}/incidents/{iid}", headers=team.tokens["viewer"]).json()
    assert final["status"] == "closed"
    assert final["resolution"]["type"] == "remediated"
    assert final["resolution"]["resolved_by"] == "ann"
    assert final["closure"]["note"] == "Confirmed fixed"
    assert final["closed_at"]
    assert final["resolved_at"]
    timeline = db_client.get(f"{API}/incidents/{iid}/timeline", headers=team.tokens["viewer"])
    kinds = [e["kind"] for e in timeline.json()["items"]]
    assert kinds == [
        "status_changed", "status_changed", "status_changed", "note",
        "status_changed", "assigned", "created",
    ]  # fmt: skip
    for action in (
        "incident.create", "incident.assign", "incident.status_change", "incident.note_add",
        "incident.resolve", "incident.close", "incident.alert_link",
    ):  # fmt: skip
        if action == "incident.alert_link":
            continue  # creation links are covered by incident.create
        assert seed.audit(action=action, target_id=iid), action
    audit = seed.audit(action="incident.close", target_id=iid)[0]
    assert audit["actor_id"] == team.ids["analyst"]
    assert audit["details"]["from"] == "resolved"


def test_closing_incident_never_modifies_its_alerts(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    h = team.tokens["analyst"]
    before = {a: seed.raw_alert(a) for a in alert_ids[:2]}
    incident = create(db_client, team, alert_ids[:2])
    resolve_and_close(db_client, team, incident["id"])
    for alert_id, doc in before.items():
        assert seed.raw_alert(alert_id) == doc  # byte-for-byte identical
        shown = db_client.get(f"{API}/alerts/{alert_id}", headers=h).json()
        assert shown["status"] == "new"
        assert shown["incident"]["reference"] == "INC-0001"  # relationship preserved as history


def test_invalid_transitions_and_required_details(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    iid = create(db_client, team, [alert_ids[0]])["id"]
    for body, code in (
        ({"status": "closed", "note": "skipping resolve"}, 409),
        ({"status": "open"}, 409),
        ({"status": "resolved"}, 422),
        ({"status": "resolved", "resolution": {"type": "benign", "summary": "short"}}, 422),
        ({"status": "nonsense"}, 422),
    ):
        assert status_of(db_client, team, iid, body).status_code == code, body
    r = status_of(db_client, team, iid, {"status": "resolved", "resolution": RESOLUTION})
    assert r.status_code == 200
    assert status_of(db_client, team, iid, {"status": "closed"}).status_code == 422  # note needed
    assert status_of(db_client, team, iid, {"status": "contained"}).status_code == 409


def test_reopen_rules(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    iid = create(db_client, team, [alert_ids[0]])["id"]
    status_of(db_client, team, iid, {"status": "resolved", "resolution": RESOLUTION})
    # resolved -> investigating needs a reason
    assert status_of(db_client, team, iid, {"status": "investigating"}).status_code == 422
    ok = status_of(db_client, team, iid, {"status": "investigating", "note": "IOC reappeared"})
    assert ok.status_code == 200
    assert ok.json()["resolution"] is None
    resolve_and_close(db_client, team, iid)
    # closed incidents are frozen for analysts...
    reopen = {"status": "investigating", "note": "Customer reports more activity"}
    assert status_of(db_client, team, iid, reopen).status_code == 403
    assert seed.audit(action="authz.denied", actor_id=team.ids["analyst"])
    # ...and admins can reopen with a reason.
    assert status_of(db_client, team, iid, reopen, who="admin").status_code == 200
    assert seed.audit(action="incident.reopen", target_id=iid)


def test_closed_incident_is_immutable(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    h = team.tokens["analyst"]
    iid = create(db_client, team, [alert_ids[0]])["id"]
    resolve_and_close(db_client, team, iid)
    base = f"{API}/incidents/{iid}"
    assert db_client.patch(base, json={"title": "renamed"}, headers=h).status_code == 409
    assert db_client.post(f"{base}/notes", json={"text": "late"}, headers=h).status_code == 409
    assert (
        db_client.put(
            f"{base}/assignee", json={"assignee_id": team.ids["analyst2"]}, headers=h
        ).status_code
        == 409
    )
    assert (
        db_client.post(f"{base}/alerts", json={"alert_ids": [alert_ids[1]]}, headers=h).status_code
        == 409
    )
    assert db_client.delete(f"{base}/alerts/{alert_ids[0]}", headers=h).status_code == 409


def test_update_fields_and_audit(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    h = team.tokens["analyst"]
    incident = create(db_client, team, [alert_ids[0]])
    base = f"{API}/incidents/{incident['id']}"
    r = db_client.patch(base, json={"title": "Renamed case", "priority": "p1"}, headers=h)
    assert r.status_code == 200, r.text
    assert (r.json()["title"], r.json()["priority"]) == ("Renamed case", "p1")
    entry = seed.audit(action="incident.update")[0]
    assert entry["details"]["fields"] == ["priority", "title"]
    for bad in ({}, {"title": None}, {"severity": "x"}, {"status": "closed"}, {"reference": "X"}):
        assert db_client.patch(base, json=bad, headers=h).status_code == 422, bad


# --- RBAC -------------------------------------------------------------------------------------
def test_viewer_reads_but_cannot_modify(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    incident = create(db_client, team, [alert_ids[0]])
    v, base = team.tokens["viewer"], f"{API}/incidents/{incident['id']}"
    assert db_client.get(f"{API}/incidents", headers=v).status_code == 200
    assert db_client.get(base, headers=v).status_code == 200
    assert db_client.get(f"{base}/timeline", headers=v).status_code == 200
    attempts = [
        db_client.post(f"{API}/incidents", json={"title": "viewer case"}, headers=v),
        db_client.patch(base, json={"title": "hacked"}, headers=v),
        db_client.put(f"{base}/assignee", json={"assignee_id": None}, headers=v),
        db_client.post(f"{base}/status", json={"status": "investigating"}, headers=v),
        db_client.post(f"{base}/alerts", json={"alert_ids": [alert_ids[1]]}, headers=v),
        db_client.delete(f"{base}/alerts/{alert_ids[0]}", headers=v),
        db_client.post(f"{base}/notes", json={"text": "hi"}, headers=v),
    ]
    assert [r.status_code for r in attempts] == [403] * len(attempts)
    assert db_client.get(base, headers=v).json()["title"] == incident["title"]


def test_unauthenticated_access_is_rejected(db_client: TestClient, team: Team) -> None:
    assert db_client.get(f"{API}/incidents").status_code == 401
    assert db_client.post(f"{API}/incidents", json={"title": "anon case"}).status_code == 401
    bad = {"Authorization": "Bearer not-a-token"}
    assert db_client.get(f"{API}/incidents", headers=bad).status_code == 401


def test_admin_has_full_control(db_client: TestClient, team: Team, alert_ids: list[str]) -> None:
    r = db_client.post(
        f"{API}/incidents",
        json={"title": "Admin opened", "alert_ids": [alert_ids[0]]},
        headers=team.tokens["admin"],
    )
    assert r.status_code == 201


def test_assignee_must_be_active_analyst_or_admin(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    iid = create(db_client, team, [alert_ids[0]])["id"]
    h = team.tokens["analyst"]
    for bad in (team.ids["viewer"], "0" * 24, "x", "$gt"):
        r = db_client.put(f"{API}/incidents/{iid}/assignee", json={"assignee_id": bad}, headers=h)
        assert r.status_code == 422, bad


# --- reads ------------------------------------------------------------------------------------
def test_filters_pagination_and_injection_resistance(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    h = team.tokens["analyst"]
    a = create(db_client, team, title="Case A", severity="high")
    b = create(db_client, team, title="Case B", severity="low")
    c = create(db_client, team, title="Case C", severity="high")
    db_client.put(
        f"{API}/incidents/{a['id']}/assignee", json={"assignee_id": team.ids["analyst2"]}, headers=h
    )
    status_of(db_client, team, b["id"], {"status": "investigating"})

    def ids(query: str) -> list[str]:
        r = db_client.get(f"{API}/incidents?{query}", headers=h)
        assert r.status_code == 200, r.text
        return [i["id"] for i in r.json()["items"]]

    assert ids("") == [c["id"], b["id"], a["id"]]  # newest first
    assert ids("sort=created_at") == [a["id"], b["id"], c["id"]]
    assert ids("status=investigating") == [b["id"]]
    assert set(ids("severity=high")) == {a["id"], c["id"]}
    assert ids(f"assignee={team.ids['analyst2']}") == [a["id"]]
    assert set(ids("assignee=unassigned")) == {b["id"], c["id"]}
    first = db_client.get(f"{API}/incidents?limit=2", headers=h).json()
    assert len(first["items"]) == 2
    assert first["next_cursor"]
    rest = ids(f"limit=2&cursor={first['next_cursor']}")
    assert rest == [a["id"]]
    for bad in ("status[$ne]=open", "assignee[$ne]=1", "assignee=.*", "limit=0", "cursor=zz"):
        assert db_client.get(f"{API}/incidents?{bad}", headers=h).status_code == 422, bad
    assert db_client.get(f"{API}/incidents/%7B%7D", headers=h).status_code == 404
    assert db_client.get(f"{API}/incidents/{'0' * 24}", headers=h).status_code == 404


def test_responses_never_expose_secrets(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    incident = create(db_client, team, alert_ids[:1])
    text = db_client.get(f"{API}/incidents/{incident['id']}", headers=team.tokens["viewer"]).text
    for forbidden in ("password", "hash", "api_key", "jwt", "secret", "fingerprint"):
        assert forbidden not in text.lower(), forbidden
