"""Simulated response playbooks end to end: definitions, approval, run, history, RBAC, audit,
idempotency, concurrency, recovery (ADR-0019). Every action is a simulation."""

import threading
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient

from tests.integration.conftest import Team
from tests.integration.helpers import API, Seeder
from tests.integration.test_incidents import create, resolve_and_close

pytestmark = pytest.mark.mongo

R = f"{API}/response"
BLOCK_STEPS = [
    {"id": "evidence", "action": "collect_evidence"},
    {"id": "block", "action": "block_ip", "depends_on": ["evidence"],
     "condition": {"type": "has_ips"}},
    {"id": "notify", "action": "notify_analyst", "depends_on": ["evidence"]},
]  # fmt: skip


def playbook_body(**over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "name": "Contain source",
        "description": "Simulated containment",
        "severities": ["info", "low", "medium", "high", "critical"],
        "requires_approval": True,
        "steps": BLOCK_STEPS,
    }
    return {**body, **over}


def make_playbook(client: TestClient, team: Team, **over: Any) -> dict[str, Any]:
    r = client.post(f"{R}/playbooks", json=playbook_body(**over), headers=team.tokens["admin"])
    assert r.status_code == 201, r.text
    out: dict[str, Any] = r.json()
    return out


def launch(
    client: TestClient, team: Team, incident_id: str, playbook_id: str, who: str = "analyst"
) -> Any:
    return client.post(
        f"{R}/incidents/{incident_id}/executions",
        json={"playbook_id": playbook_id},
        headers=team.tokens[who],
    )


def act(client: TestClient, team: Team, execution_id: str, verb: str, who: str, **body: Any) -> Any:
    return client.post(f"{R}/executions/{execution_id}/{verb}", json=body, headers=team.tokens[who])


def run_to_end(
    client: TestClient, team: Team, incident_id: str, playbook_id: str
) -> dict[str, Any]:
    ex = launch(client, team, incident_id, playbook_id).json()
    assert act(client, team, ex["id"], "approve", "admin").status_code == 200
    r = act(client, team, ex["id"], "run", "analyst")
    assert r.status_code == 200, r.text
    out: dict[str, Any] = r.json()
    return out


@pytest.fixture
def incident(db_client: TestClient, team: Team, alert_ids: list[str]) -> dict[str, Any]:
    return create(db_client, team, alert_ids[:2], severity="high")


# --- definitions -------------------------------------------------------------------------------
def test_action_catalog_is_closed_and_states_simulation(db_client: TestClient, team: Team) -> None:
    body = db_client.get(f"{R}/actions", headers=team.tokens["viewer"]).json()
    assert {a["type"] for a in body["items"]} == {
        "block_ip", "disable_account", "isolate_endpoint", "collect_evidence", "notify_analyst",
    }  # fmt: skip
    assert all(a["simulated"] is True for a in body["items"])
    assert "simulation" in body["notice"].lower()


def test_playbook_crud_versioning_and_audit(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    pb = make_playbook(db_client, team)
    assert pb["version"] == 1
    assert len(pb["definition_hash"]) == 64
    dup = db_client.post(f"{R}/playbooks", json=playbook_body(), headers=team.tokens["admin"])
    assert dup.status_code == 409
    upd = db_client.patch(
        f"{R}/playbooks/{pb['id']}",
        json={"expected_version": 1, "description": "changed", "enabled": False},
        headers=team.tokens["admin"],
    )
    assert upd.status_code == 200, upd.text
    assert upd.json()["version"] == 2
    assert upd.json()["definition_hash"] != pb["definition_hash"]
    stale = db_client.patch(
        f"{R}/playbooks/{pb['id']}",
        json={"expected_version": 1, "description": "lost update"},
        headers=team.tokens["admin"],
    )
    assert stale.status_code == 409
    actions = {a["action"] for a in seed.audit(target_type="playbook")}
    assert actions == {"playbook.create", "playbook.update"}


@pytest.mark.parametrize(
    "bad",
    [
        {"steps": [{"id": "a", "action": "run_shell"}]},
        {"steps": [{"id": "a", "action": "collect_evidence", "depends_on": ["zzz"]}]},
        {"requires_approval": False},  # block_ip is impactful
        {"steps": [{"id": "a", "action": "block_ip", "params": {"target": "explicit",
                                                                "ips": ["1.1.1.1; id"]}}]},
        {"extra": "field"},
    ],
)  # fmt: skip
def test_invalid_playbooks_are_rejected_with_422(
    db_client: TestClient, team: Team, bad: dict[str, Any]
) -> None:
    r = db_client.post(f"{R}/playbooks", json=playbook_body(**bad), headers=team.tokens["admin"])
    assert r.status_code == 422


def test_an_invalid_edit_is_rejected_with_a_readable_reason_and_changes_nothing(
    db_client: TestClient, team: Team
) -> None:
    pb = make_playbook(db_client, team)
    steps = [
        {"id": "a", "action": "collect_evidence", "depends_on": ["b"]},
        {"id": "b", "action": "collect_evidence"},
    ]
    r = db_client.patch(
        f"{R}/playbooks/{pb['id']}",
        json={"expected_version": 1, "steps": steps},
        headers=team.tokens["admin"],
    )
    assert r.status_code == 422
    assert "not an earlier step" in r.json()["detail"]
    nulls = db_client.patch(
        f"{R}/playbooks/{pb['id']}",
        json={"expected_version": 1, "name": None},
        headers=team.tokens["admin"],
    )
    assert nulls.status_code == 422
    unchanged = db_client.get(f"{R}/playbooks/{pb['id']}", headers=team.tokens["viewer"]).json()
    assert unchanged["version"] == 1


def test_editing_a_playbook_never_changes_an_existing_execution(
    db_client: TestClient, team: Team, incident: dict[str, Any]
) -> None:
    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    db_client.patch(
        f"{R}/playbooks/{pb['id']}",
        json={"expected_version": 1, "steps": [{"id": "only", "action": "collect_evidence"}]},
        headers=team.tokens["admin"],
    )
    assert act(db_client, team, ex["id"], "approve", "admin").status_code == 200
    done = act(db_client, team, ex["id"], "run", "analyst").json()
    assert [s["id"] for s in done["steps"]] == ["evidence", "block", "notify"]
    assert done["playbook"]["version"] == 1
    assert done["playbook"]["definition_hash"] == pb["definition_hash"]
    assert [s["id"] for s in done["playbook_snapshot"]["steps"]] == ["evidence", "block", "notify"]


# --- lifecycle ---------------------------------------------------------------------------------
def test_full_lifecycle_runs_every_step_as_a_simulation(
    db_client: TestClient, team: Team, incident: dict[str, Any]
) -> None:
    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"])
    assert ex.status_code == 201, ex.text
    body = ex.json()
    assert body["status"] == "pending_approval"
    assert body["reference"] == "RSP-000001"
    assert body["simulated"] is True
    assert body["real_world_effect"] == "none"
    assert all(s["status"] == "pending" for s in body["steps"])
    # cannot run before approval
    assert act(db_client, team, body["id"], "run", "analyst").status_code == 409

    approved = act(db_client, team, body["id"], "approve", "admin", note="ok")
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"
    assert approved.json()["approval"]["decided_by"]["username"] == "root"

    done = act(db_client, team, body["id"], "run", "analyst").json()
    assert done["status"] == "completed", done
    assert [s["status"] for s in done["steps"]] == ["completed"] * 3
    assert done["summary"] == {
        "total": 3,
        "completed": 3,
        "failed": 0,
        "skipped": 0,
        "cancelled": 0,
    }
    for step in done["steps"]:
        assert step["result"]["simulated"] is True
        assert step["result"]["real_world_effect"] == "none"
    block = done["steps"][1]["result"]
    assert block["entries"], block
    assert done["started_at"]
    assert done["finished_at"]


def test_condition_skips_a_step_and_dependents_follow(db_client: TestClient, team: Team) -> None:
    manual = create(db_client, team, severity="low")  # no alerts => no IPs or accounts
    pb = make_playbook(
        db_client,
        team,
        steps=[
            {"id": "block", "action": "block_ip", "condition": {"type": "has_ips"}},
            {"id": "notify", "action": "notify_analyst", "depends_on": ["block"]},
            {"id": "evidence", "action": "collect_evidence"},
        ],
    )
    done = run_to_end(db_client, team, manual["id"], pb["id"])
    statuses = {s["id"]: (s["status"], s["skipped_reason"]) for s in done["steps"]}
    assert statuses["block"] == ("skipped", "condition_not_met:has_ips")
    assert statuses["notify"] == ("skipped", "dependency_not_met:block")
    assert statuses["evidence"][0] == "completed"
    assert done["status"] == "completed"


def test_failed_steps_keep_history_and_give_partial_or_failed(
    db_client: TestClient, team: Team
) -> None:
    manual = create(db_client, team, severity="low")
    pb = make_playbook(
        db_client,
        team,
        name="Partial",
        steps=[
            {"id": "evidence", "action": "collect_evidence"},
            {"id": "block", "action": "block_ip"},  # no targets => fails
            {"id": "notify", "action": "notify_analyst"},
        ],
    )
    done = run_to_end(db_client, team, manual["id"], pb["id"])
    assert done["status"] == "partially_completed"
    by = {s["id"]: s for s in done["steps"]}
    assert by["block"]["status"] == "failed"
    assert "No source IP" in by["block"]["error"]
    assert by["evidence"]["result"] is not None
    only_fail = make_playbook(
        db_client, team, name="Fails", steps=[{"id": "block", "action": "block_ip"}]
    )
    other = create(db_client, team, title="Another one", severity="low")
    assert run_to_end(db_client, team, other["id"], only_fail["id"])["status"] == "failed"


def test_reject_requires_a_reason_and_is_final(
    db_client: TestClient, team: Team, incident: dict[str, Any]
) -> None:
    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    assert act(db_client, team, ex["id"], "reject", "admin").status_code == 422
    r = act(db_client, team, ex["id"], "reject", "admin", note="Too risky for production")
    assert r.status_code == 200
    assert r.json()["status"] == "rejected"
    assert all(s["status"] == "cancelled" for s in r.json()["steps"])
    for verb in ("approve", "run", "reject"):
        assert act(db_client, team, ex["id"], verb, "admin", note="again").status_code == 409
    # a rejected request frees the pair: it can be requested again
    assert launch(db_client, team, incident["id"], pb["id"]).status_code == 201


def test_cancel_before_run_and_requester_or_admin_only(
    db_client: TestClient, team: Team, incident: dict[str, Any], seed: Seeder
) -> None:
    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    denied = act(db_client, team, ex["id"], "cancel", "analyst2")
    assert denied.status_code == 403
    assert seed.audit(action="authz.denied", target_id=ex["id"])
    ok = act(db_client, team, ex["id"], "cancel", "analyst")
    assert ok.status_code == 200
    assert ok.json()["status"] == "cancelled"
    assert act(db_client, team, ex["id"], "cancel", "analyst").status_code == 409
    assert act(db_client, team, ex["id"], "run", "analyst").status_code == 409


def test_a_playbook_that_needs_no_approval_starts_approved(
    db_client: TestClient, team: Team, incident: dict[str, Any]
) -> None:
    pb = make_playbook(
        db_client, team, name="Read only", requires_approval=False,
        steps=[{"id": "evidence", "action": "collect_evidence"}],
    )  # fmt: skip
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    assert ex["status"] == "approved"
    assert ex["approval"]["required"] is False
    assert act(db_client, team, ex["id"], "run", "analyst").json()["status"] == "completed"


# --- four-eyes and RBAC ------------------------------------------------------------------------
def test_requester_cannot_approve_their_own_request(
    db_client: TestClient, team: Team, incident: dict[str, Any], seed: Seeder
) -> None:
    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"], who="admin").json()
    r = act(db_client, team, ex["id"], "approve", "admin")
    assert r.status_code == 403
    assert seed.audit(action="authz.denied", target_id=ex["id"])


def test_self_approval_is_possible_only_when_configured(
    mongo_uri: str, db_name: str, db_settings: Any
) -> None:
    from fastapi import FastAPI

    from app.main import create_app

    settings = db_settings.model_copy(update={"response_allow_self_approval": True})
    app: FastAPI = create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        from tests.integration.helpers import bearer

        seeder = Seeder(mongo_uri, db_name)
        seeder.user("solo", "admin")
        headers = bearer(client, "solo")
        team = Team(tokens={"admin": headers, "analyst": headers}, ids={})
        manual = client.post(
            f"{API}/incidents", json={"title": "Solo case", "severity": "high"}, headers=headers
        ).json()
        pb = make_playbook(client, team, requires_approval=True)
        ex = launch(client, team, manual["id"], pb["id"], who="admin").json()
        assert act(client, team, ex["id"], "approve", "admin").status_code == 200
        audit = seeder.audit(action="response.approve")
        assert audit[0]["details"]["self_approval"] is True


@pytest.mark.parametrize(
    ("method", "path", "allowed"),
    [
        ("post", "/playbooks", {"admin"}),
        ("patch", "/playbooks/{pb}", {"admin"}),
        ("post", "/incidents/{inc}/executions", {"analyst", "analyst2", "admin"}),
        ("post", "/executions/{ex}/approve", {"admin"}),
        ("post", "/executions/{ex}/reject", {"admin"}),
        ("post", "/executions/{ex}/run", {"analyst", "analyst2", "admin"}),
        ("post", "/executions/{ex}/cancel", {"analyst", "analyst2", "admin"}),
        ("get", "/playbooks", {"viewer", "analyst", "analyst2", "admin"}),
        ("get", "/executions", {"viewer", "analyst", "analyst2", "admin"}),
        ("get", "/actions", {"viewer", "analyst", "analyst2", "admin"}),
    ],
)
def test_role_matrix_is_enforced_before_any_work(
    db_client: TestClient, team: Team, incident: dict[str, Any], method: str, path: str,
    allowed: set[str],
) -> None:  # fmt: skip
    pb = make_playbook(db_client, team, name="Matrix")
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    url = R + path.format(pb=pb["id"], inc=incident["id"], ex=ex["id"])
    body = {
        "/playbooks": playbook_body(name="Another"),
        "/playbooks/{pb}": {"expected_version": 1, "enabled": True},
        "/incidents/{inc}/executions": {"playbook_id": pb["id"]},
    }.get(path, {"note": "x"})
    for role in ("viewer", "analyst", "analyst2", "admin"):
        if role in allowed:
            continue
        r = db_client.request(method, url, json=body, headers=team.tokens[role])
        assert r.status_code == 403, (role, r.text)
    anon = db_client.request(method, url, json=body)
    assert anon.status_code == 401


def test_denied_attempts_do_not_change_state(
    db_client: TestClient, team: Team, incident: dict[str, Any], seed: Seeder
) -> None:
    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    assert act(db_client, team, ex["id"], "approve", "analyst2").status_code == 403
    still = db_client.get(f"{R}/executions/{ex['id']}", headers=team.tokens["viewer"]).json()
    assert still["status"] == "pending_approval"
    assert seed.audit(action="response.approve") == []


# --- validity of the target incident -----------------------------------------------------------
def test_launch_validates_playbook_and_incident(
    db_client: TestClient, team: Team, incident: dict[str, Any]
) -> None:
    disabled = make_playbook(db_client, team, name="Off", enabled=False)
    assert launch(db_client, team, incident["id"], disabled["id"]).status_code == 409
    narrow = make_playbook(db_client, team, name="Critical only", severities=["critical"])
    assert launch(db_client, team, incident["id"], narrow["id"]).status_code == 409
    fine = make_playbook(db_client, team, name="Fine")
    assert launch(db_client, team, "0" * 24, fine["id"]).status_code == 404
    assert launch(db_client, team, incident["id"], "f" * 24).status_code == 404
    bad = db_client.post(
        f"{R}/incidents/{incident['id']}/executions",
        json={"playbook_id": "not-an-id"},
        headers=team.tokens["analyst"],
    )
    assert bad.status_code == 422


def test_closed_incident_cannot_be_targeted_and_pending_runs_cannot_proceed(
    db_client: TestClient, team: Team, incident: dict[str, Any]
) -> None:
    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    resolve_and_close(db_client, team, incident["id"])
    assert act(db_client, team, ex["id"], "approve", "admin").status_code == 409
    again = launch(db_client, team, incident["id"], pb["id"])
    assert again.status_code == 409
    # history is untouched and still readable
    got = db_client.get(f"{R}/executions/{ex['id']}", headers=team.tokens["viewer"])
    assert got.json()["status"] == "pending_approval"


def test_applicable_filter_lists_only_matching_enabled_playbooks(
    db_client: TestClient, team: Team, incident: dict[str, Any]
) -> None:
    make_playbook(db_client, team, name="Matches")
    make_playbook(db_client, team, name="Wrong severity", severities=["low"])
    make_playbook(db_client, team, name="Disabled", enabled=False)
    r = db_client.get(
        f"{R}/playbooks", params={"applicable_to": incident["id"]}, headers=team.tokens["viewer"]
    )
    assert [p["name"] for p in r.json()["items"]] == ["Matches"]
    assert db_client.get(f"{R}/playbooks?bogus=1", headers=team.tokens["viewer"]).status_code == 422


# --- idempotency and concurrency ---------------------------------------------------------------
def test_duplicate_active_requests_are_rejected_cleanly(
    db_client: TestClient, team: Team, incident: dict[str, Any]
) -> None:
    pb = make_playbook(db_client, team)
    first = launch(db_client, team, incident["id"], pb["id"])
    second = launch(db_client, team, incident["id"], pb["id"], who="analyst2")
    assert first.status_code == 201
    assert second.status_code == 409
    assert first.json()["reference"] in second.json()["detail"]
    listed = db_client.get(
        f"{R}/executions", params={"incident_id": incident["id"]}, headers=team.tokens["viewer"]
    ).json()
    assert len(listed["items"]) == 1
    # after it finishes, the same playbook may be requested again
    assert act(db_client, team, first.json()["id"], "cancel", "analyst").status_code == 200
    assert launch(db_client, team, incident["id"], pb["id"]).status_code == 201


def test_concurrent_launches_create_exactly_one_execution(
    db_client: TestClient, team: Team, incident: dict[str, Any]
) -> None:
    pb = make_playbook(db_client, team)
    codes: list[int] = []

    def go() -> None:
        codes.append(launch(db_client, team, incident["id"], pb["id"]).status_code)

    threads = [threading.Thread(target=go) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [201] + [409] * 7


def test_concurrent_runs_execute_once(
    db_client: TestClient, team: Team, incident: dict[str, Any], seed: Seeder
) -> None:
    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    act(db_client, team, ex["id"], "approve", "admin")
    codes: list[int] = []

    def go() -> None:
        codes.append(act(db_client, team, ex["id"], "run", "analyst").status_code)

    threads = [threading.Thread(target=go) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert codes.count(200) == 1
    assert set(codes) <= {200, 409}
    assert len(seed.audit(action="response.run")) == 1
    final = db_client.get(f"{R}/executions/{ex['id']}", headers=team.tokens["viewer"]).json()
    assert final["status"] == "completed"
    assert [s["status"] for s in final["steps"]] == ["completed"] * 3


def test_concurrent_approve_and_reject_have_one_winner(
    db_client: TestClient, team: Team, incident: dict[str, Any]
) -> None:
    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    results: dict[str, int] = {}

    def go(verb: str) -> None:
        results[verb] = act(db_client, team, ex["id"], verb, "admin", note="race").status_code

    threads = [threading.Thread(target=go, args=(v,)) for v in ("approve", "reject")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results.values()) == [200, 409]


# --- incident integration, history and audit ---------------------------------------------------
def test_incident_history_and_audit_record_every_transition(
    db_client: TestClient, team: Team, incident: dict[str, Any], seed: Seeder
) -> None:
    pb = make_playbook(db_client, team)
    done = run_to_end(db_client, team, incident["id"], pb["id"])
    timeline = db_client.get(
        f"{API}/incidents/{incident['id']}/timeline", headers=team.tokens["viewer"]
    ).json()["items"]
    kinds = [e["kind"] for e in timeline]
    for kind in ("response_requested", "response_approved", "response_finished"):
        assert kind in kinds
    assert all(
        e["data"].get("simulated") is True for e in timeline if e["kind"].startswith("response_")
    )
    actions = {a["action"] for a in seed.audit(target_id=done["id"])}
    assert actions == {"response.request", "response.approve", "response.run", "response.finish"}
    listed = db_client.get(
        f"{R}/executions", params={"incident_id": incident["id"]}, headers=team.tokens["viewer"]
    ).json()
    assert [e["id"] for e in listed["items"]] == [done["id"]]
    # alerts and incident are untouched by a simulated run
    after = db_client.get(f"{API}/incidents/{incident['id']}", headers=team.tokens["viewer"]).json()
    assert after["status"] == "open"
    assert after["alert_count"] == incident["alert_count"]


def test_audit_never_contains_step_results_or_secrets(
    db_client: TestClient, team: Team, incident: dict[str, Any], seed: Seeder
) -> None:
    pb = make_playbook(db_client, team)
    done = run_to_end(db_client, team, incident["id"], pb["id"])
    for record in seed.audit(target_id=done["id"]):
        text = repr(record["details"])
        assert "entries" not in text
        assert "message" not in text
        assert "203.0.113.9" not in text


def test_execution_listing_paginates_and_filters(db_client: TestClient, team: Team) -> None:
    pb = make_playbook(db_client, team, requires_approval=True)
    for i in range(3):
        inc = create(db_client, team, title=f"Case number {i}", severity="high")
        launch(db_client, team, inc["id"], pb["id"])
    h = team.tokens["viewer"]
    first = db_client.get(f"{R}/executions", params={"limit": 2}, headers=h).json()
    assert len(first["items"]) == 2
    assert first["next_cursor"]
    second = db_client.get(
        f"{R}/executions", params={"limit": 2, "cursor": first["next_cursor"]}, headers=h
    ).json()
    assert len(second["items"]) == 1
    assert second["next_cursor"] is None
    pending = db_client.get(f"{R}/executions", params={"status": "pending_approval"}, headers=h)
    assert len(pending.json()["items"]) == 3
    none = db_client.get(f"{R}/executions", params={"status": "completed"}, headers=h)
    assert none.json()["items"] == []
    assert db_client.get(f"{R}/executions?status=bogus", headers=h).status_code == 422
    assert db_client.get(f"{R}/executions?cursor=zzz", headers=h).status_code == 422
    assert db_client.get(f"{R}/executions/nope", headers=h).status_code == 404


# --- cancellation of a running execution and stale-run recovery --------------------------------
def raw_update(mongo_uri: str, db_name: str, oid: Any, changes: dict[str, Any]) -> None:
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        client[db_name].playbook_executions.update_one({"_id": oid}, {"$set": changes})


def raw_get(mongo_uri: str, db_name: str, oid: Any) -> dict[str, Any]:
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        doc = client[db_name].playbook_executions.find_one({"_id": oid})
    assert doc is not None
    return doc


def test_cancel_requested_during_a_run_stops_before_the_next_step(
    db_client: TestClient, team: Team, incident: dict[str, Any], mongo_uri: str, db_name: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    from bson import ObjectId

    from app.modules.response import service as service_module

    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    act(db_client, team, ex["id"], "approve", "admin")
    real = service_module.ResponseService._simulate_step
    seen: list[str] = []

    def flag_after_first(step: dict[str, Any], sim: Any) -> Any:
        outcome = real(step, sim)
        seen.append(step["id"])
        if len(seen) == 1:  # a second request cancels while the run is in flight
            raw_update(
                mongo_uri,
                db_name,
                ObjectId(ex["id"]),
                {
                    "cancel_requested": True,
                    "cancelled_by": {"id": team.ids["analyst"], "username": "ann"},
                },
            )
        return outcome

    monkeypatch.setattr(
        service_module.ResponseService, "_simulate_step", staticmethod(flag_after_first)
    )
    done = act(db_client, team, ex["id"], "run", "analyst").json()
    assert done["status"] == "cancelled"
    assert [s["status"] for s in done["steps"]] == ["completed", "cancelled", "cancelled"]
    assert done["steps"][0]["result"] is not None  # history of finished steps is kept
    assert done["cancelled_by"]["username"] == "ann"


def test_cancel_endpoint_on_a_running_execution_sets_the_flag(
    db_client: TestClient, team: Team, incident: dict[str, Any], mongo_uri: str, db_name: str
) -> None:
    from bson import ObjectId

    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    raw_update(mongo_uri, db_name, ObjectId(ex["id"]), {"status": "running", "run_token": "t"})
    r = act(db_client, team, ex["id"], "cancel", "analyst")
    assert r.status_code == 200
    assert r.json()["status"] == "running"
    assert r.json()["cancel_requested"] is True


def test_stale_runs_are_closed_out_without_losing_finished_steps(
    db_client: TestClient, team: Team, incident: dict[str, Any], mongo_uri: str, db_name: str,
    db_settings: Any,
) -> None:  # fmt: skip
    import asyncio

    from bson import ObjectId

    from app.db.client import create_client
    from app.modules.response.deps import build_standalone_response_service

    pb = make_playbook(db_client, team)
    ex = launch(db_client, team, incident["id"], pb["id"]).json()
    old = datetime.now(UTC) - timedelta(hours=1)
    oid = ObjectId(ex["id"])
    steps = raw_get(mongo_uri, db_name, oid)["steps"]
    steps[0].update(status="completed", result={"simulated": True})
    steps[1].update(status="running")
    raw_update(
        mongo_uri,
        db_name,
        oid,
        {"status": "running", "run_token": "dead", "heartbeat_at": old, "steps": steps},
    )

    async def recover() -> int:
        client = create_client(db_settings)
        try:
            return await build_standalone_response_service(
                db_settings, client[db_name]
            ).recover_stale()
        finally:
            await client.close()

    assert asyncio.run(recover()) == 1
    assert asyncio.run(recover()) == 0  # idempotent
    got = db_client.get(f"{R}/executions/{ex['id']}", headers=team.tokens["viewer"]).json()
    assert got["status"] == "partially_completed"
    assert [s["status"] for s in got["steps"]] == ["completed", "failed", "cancelled"]
    assert "Interrupted" in got["steps"][1]["error"]
    # the pair is free again
    assert launch(db_client, team, incident["id"], pb["id"]).status_code == 201
