"""External log-source registry: identity, key binding, metrics, authorization, rotation."""

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pymongo import MongoClient

from app.common.ratelimit import RateLimiter
from tests.integration.conftest import Team
from tests.integration.helpers import API, Seeder, ingest, make_event

pytestmark = pytest.mark.mongo


def create_source(
    client: TestClient, team: Team, name: str = "web-forwarder", **extra: Any
) -> dict[str, Any]:
    response = client.post(
        f"{API}/sources", json={"name": name, **extra}, headers=team.tokens["admin"]
    )
    assert response.status_code == 201, response.text
    return dict(response.json())


def issue_key(
    client: TestClient, team: Team, source_id: str, name: str = "primary"
) -> dict[str, Any]:
    response = client.post(
        f"{API}/sources/{source_id}/keys", json={"name": name}, headers=team.tokens["admin"]
    )
    assert response.status_code == 201, response.text
    return dict(response.json())


def get_source(
    client: TestClient, team: Team, source_id: str, role: str = "analyst"
) -> dict[str, Any]:
    response = client.get(f"{API}/sources/{source_id}", headers=team.tokens[role])
    assert response.status_code == 200, response.text
    return dict(response.json())


@pytest.fixture
def source(db_client: TestClient, team: Team) -> dict[str, Any]:
    return create_source(db_client, team)


# --- authorization ------------------------------------------------------------------------


def test_anonymous_and_viewer_cannot_read_the_registry(
    db_client: TestClient, team: Team, source: dict[str, Any]
) -> None:
    sid = source["id"]
    assert db_client.get(f"{API}/sources").status_code == 401
    assert db_client.get(f"{API}/sources", headers=team.tokens["viewer"]).status_code == 403
    assert db_client.get(f"{API}/sources/{sid}", headers=team.tokens["viewer"]).status_code == 403


def test_analysts_read_but_only_admins_change_anything(
    db_client: TestClient, team: Team, source: dict[str, Any]
) -> None:
    sid, analyst = source["id"], team.tokens["analyst"]
    assert db_client.get(f"{API}/sources", headers=analyst).status_code == 200
    assert get_source(db_client, team, sid)["name"] == "web-forwarder"
    attempts = [
        ("post", f"{API}/sources", {"name": "other-source"}),
        ("patch", f"{API}/sources/{sid}", {"status": "disabled"}),
        ("post", f"{API}/sources/{sid}/keys", {"name": "k"}),
        ("post", f"{API}/sources/{sid}/keys/{'a' * 24}/rotate", {}),
    ]
    for method, url, body in attempts:
        denied = db_client.request(method.upper(), url, json=body, headers=analyst)
        assert denied.status_code == 403, (method, url)
        unauth = db_client.request(method.upper(), url, json=body)
        assert unauth.status_code == 401, (method, url)
    assert get_source(db_client, team, sid)["status"] == "active"  # nothing changed


# --- registration and identity ------------------------------------------------------------


def test_registration_validates_and_rejects_duplicates(db_client: TestClient, team: Team) -> None:
    admin = team.tokens["admin"]
    for bad in ["", "A", "UPPER", "has space", "-lead", "x" * 80, "../etc", "a$b"]:
        r = db_client.post(f"{API}/sources", json={"name": bad}, headers=admin)
        assert r.status_code == 422, bad
    extra = db_client.post(f"{API}/sources", json={"name": "ok-name", "owner": "x"}, headers=admin)
    assert extra.status_code == 422
    bad_kind = db_client.post(
        f"{API}/sources", json={"name": "ok-name", "kind": "bogus"}, headers=admin
    )
    assert bad_kind.status_code == 422
    assert (
        db_client.post(f"{API}/sources", json={"name": "ok-name"}, headers=admin).status_code == 201
    )
    assert (
        db_client.post(f"{API}/sources", json={"name": "ok-name"}, headers=admin).status_code == 409
    )


def test_new_source_starts_active_with_zeroed_metrics_and_is_audited(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    created = create_source(db_client, team, kind="syslog_forwarder", description="  edge  ")
    assert created["status"] == "active"
    assert created["kind"] == "syslog_forwarder"
    assert created["description"] == "edge"
    assert created["last_seen_at"] is None
    assert created["stats"] == {
        "batches": 0, "accepted": 0, "duplicates": 0, "rejected": 0, "failed": 0, "rate_limited": 0,
    }  # fmt: skip
    assert created["active_keys"] == 0
    (entry,) = seed.audit(action="source.create")
    assert entry["actor_role"] == "admin"
    assert entry["target_id"] == created["id"]


def test_unknown_source_is_404(db_client: TestClient, team: Team) -> None:
    assert (
        db_client.get(f"{API}/sources/{'f' * 24}", headers=team.tokens["admin"]).status_code == 404
    )
    assert db_client.get(f"{API}/sources/not-an-id", headers=team.tokens["admin"]).status_code in (
        404,
        422,
    )


# --- key binding and metrics --------------------------------------------------------------


def test_key_value_is_shown_once_and_never_again(
    db_client: TestClient, team: Team, source: dict[str, Any], seed: Seeder
) -> None:
    issued = issue_key(db_client, team, source["id"])
    key = issued["api_key"]
    assert key.startswith("soclite_")
    assert issued["source_id"] == source["id"]
    sid = source["id"]
    views = [
        db_client.get(f"{API}/sources/{sid}", headers=team.tokens["admin"]).text,
        db_client.get(f"{API}/sources", headers=team.tokens["admin"]).text,
        db_client.get(f"{API}/api-keys", headers=team.tokens["admin"]).text,
        str(seed.audit()),
    ]
    for view in views:
        assert key not in view
    detail = get_source(db_client, team, sid)
    assert [k["key_prefix"] for k in detail["keys"]] == [issued["key_prefix"]]
    assert all("api_key" not in k and "key_hash" not in k for k in detail["keys"])


def test_ingest_through_a_bound_key_updates_identity_and_metrics(
    db_client: TestClient, team: Team, source: dict[str, Any], mongo_uri: str, db_name: str
) -> None:
    key = issue_key(db_client, team, source["id"])["api_key"]
    events = [make_event(fingerprint=f"s-{i}") for i in range(3)]
    assert ingest(db_client, key, events).status_code == 201
    assert ingest(db_client, key, events[:1]).status_code == 201  # duplicate re-delivery
    invalid = ingest(db_client, key, [make_event(fingerprint="ok-1"), {"nonsense": True}])
    assert invalid.status_code == 207
    detail = get_source(db_client, team, source["id"])
    assert detail["stats"] == {
        "batches": 3, "accepted": 4, "duplicates": 1, "rejected": 1, "failed": 0, "rate_limited": 0,
    }  # fmt: skip
    assert detail["last_error"] == "rejected_events"
    assert detail["last_error_at"]
    assert detail["last_seen_at"]
    assert detail["active_keys"] == 1
    with MongoClient[dict[str, Any]](mongo_uri) as c:
        stamped = c[db_name].events.count_documents({"source_id": {"$exists": True}})
    assert stamped == 4  # every stored event carries the source identity


def test_metrics_hold_counts_and_codes_never_event_content(
    db_client: TestClient, team: Team, source: dict[str, Any], mongo_uri: str, db_name: str
) -> None:
    key = issue_key(db_client, team, source["id"])["api_key"]
    ingest(db_client, key, [{"description": "TOP-SECRET-CONTENT"}])
    with MongoClient[dict[str, Any]](mongo_uri) as c:
        raw = str(c[db_name].sources.find_one({"name": "web-forwarder"}))
    assert "TOP-SECRET-CONTENT" not in raw


def test_rate_limit_hits_are_counted_per_source(
    db_app: FastAPI, db_client: TestClient, team: Team, source: dict[str, Any]
) -> None:
    key = issue_key(db_client, team, source["id"])["api_key"]
    db_app.state.ingest_limiter = RateLimiter(2)
    response = ingest(db_client, key, [make_event(fingerprint=f"r-{i}") for i in range(3)])
    assert response.status_code == 429
    detail = get_source(db_client, team, source["id"])
    assert detail["stats"]["rate_limited"] == 1
    assert detail["stats"]["batches"] == 0
    assert detail["last_error"] == "rate_limited"


def test_allowed_apps_restricts_what_a_source_may_send(db_client: TestClient, team: Team) -> None:
    src = create_source(db_client, team, "ssh-only", allowed_apps=["sshd"])
    key = issue_key(db_client, team, src["id"])["api_key"]
    mixed = ingest(
        db_client,
        key,
        [
            make_event(fingerprint="a", source_app="sshd"),
            make_event(fingerprint="b", source_app="nginx"),
        ],
    )
    assert mixed.status_code == 207
    body = mixed.json()
    assert (body["accepted"], body["rejected"]) == (1, 1)
    assert body["errors"][0]["errors"][0]["loc"] == ["source_app"]
    only_bad = ingest(db_client, key, [make_event(fingerprint="c", source_app="nginx")])
    assert only_bad.status_code == 422
    assert get_source(db_client, team, src["id"])["stats"]["rejected"] == 2


def test_allow_list_can_be_edited_and_cleared(db_client: TestClient, team: Team) -> None:
    src = create_source(db_client, team, "edit-me", allowed_apps=["sshd"])
    key = issue_key(db_client, team, src["id"])["api_key"]
    url, admin = f"{API}/sources/{src['id']}", team.tokens["admin"]
    assert db_client.patch(url, json={"allowed_apps": []}, headers=admin).status_code == 200
    assert ingest(db_client, key, [make_event(source_app="nginx")]).status_code == 201


def test_legacy_unbound_keys_keep_working(db_client: TestClient, team: Team) -> None:
    legacy = db_client.post(f"{API}/api-keys", json={"name": "old"}, headers=team.tokens["admin"])
    assert ingest(db_client, legacy.json()["api_key"], [make_event()]).status_code == 201


# --- status, revocation ------------------------------------------------------------------


def test_disabling_a_source_blocks_its_keys_and_looks_like_a_bad_key(
    db_client: TestClient, team: Team, source: dict[str, Any], seed: Seeder
) -> None:
    key = issue_key(db_client, team, source["id"])["api_key"]
    admin, url = team.tokens["admin"], f"{API}/sources/{source['id']}"
    assert db_client.patch(url, json={"status": "disabled"}, headers=admin).status_code == 200
    blocked = ingest(db_client, key, [make_event()])
    assert blocked.status_code == 401
    assert blocked.headers["www-authenticate"] == "ApiKey"
    assert "disabled" not in blocked.text  # same response as any bad key
    (failure,) = seed.audit(action="apikey.auth.failure")
    assert failure["details"] == {"reason": "source_disabled"}
    assert db_client.post(f"{url}/keys", json={"name": "n"}, headers=admin).status_code == 409
    assert db_client.patch(url, json={"status": "active"}, headers=admin).status_code == 200
    assert ingest(db_client, key, [make_event()]).status_code == 201  # the same key works again


def test_revoking_a_source_key_stops_it_immediately(
    db_client: TestClient, team: Team, source: dict[str, Any]
) -> None:
    issued = issue_key(db_client, team, source["id"])
    other = issue_key(db_client, team, source["id"], "second")
    assert (
        db_client.delete(f"{API}/api-keys/{issued['id']}", headers=team.tokens["admin"]).status_code
        == 204
    )
    assert ingest(db_client, issued["api_key"], [make_event()]).status_code == 401
    assert ingest(db_client, other["api_key"], [make_event()]).status_code == 201
    assert get_source(db_client, team, source["id"])["active_keys"] == 1


# --- rotation ----------------------------------------------------------------------------


def rotate(client: TestClient, team: Team, sid: str, kid: str, **body: Any) -> Any:
    return client.post(
        f"{API}/sources/{sid}/keys/{kid}/rotate", json=body, headers=team.tokens["admin"]
    )


def test_rotation_overlaps_then_the_old_key_expires(
    db_client: TestClient, team: Team, source: dict[str, Any], mongo_uri: str, db_name: str
) -> None:
    old = issue_key(db_client, team, source["id"])
    response = rotate(db_client, team, source["id"], old["id"], grace_hours=2)
    assert response.status_code == 201, response.text
    new = response.json()
    assert new["api_key"] != old["api_key"]
    assert new["source_id"] == source["id"]
    assert response.headers["cache-control"] == "no-store"
    # during the grace period both work, so the sender can switch without downtime
    assert ingest(db_client, old["api_key"], [make_event(fingerprint="o")]).status_code == 201
    assert ingest(db_client, new["api_key"], [make_event(fingerprint="n")]).status_code == 201
    keys = {k["id"]: k for k in get_source(db_client, team, source["id"])["keys"]}
    expiry = datetime.fromisoformat(keys[old["id"]]["expires_at"])
    assert timedelta(hours=1, minutes=55) < expiry - datetime.now(UTC) <= timedelta(hours=2)
    assert keys[new["id"]]["expires_at"] is None
    # grace elapsed: only the new key works
    with MongoClient[dict[str, Any]](mongo_uri) as c:
        c[db_name].api_keys.update_one(
            {"key_prefix": old["key_prefix"]},
            {"$set": {"expires_at": datetime.now(UTC) - timedelta(seconds=1)}},
        )
    assert ingest(db_client, old["api_key"], [make_event(fingerprint="o2")]).status_code == 401
    assert ingest(db_client, new["api_key"], [make_event(fingerprint="n2")]).status_code == 201
    assert get_source(db_client, team, source["id"])["active_keys"] == 1


def test_zero_grace_retires_the_old_key_at_once(
    db_client: TestClient, team: Team, source: dict[str, Any]
) -> None:
    old = issue_key(db_client, team, source["id"])
    new = rotate(db_client, team, source["id"], old["id"], grace_hours=0).json()
    assert ingest(db_client, old["api_key"], [make_event()]).status_code == 401
    assert ingest(db_client, new["api_key"], [make_event()]).status_code == 201


def test_rotation_preconditions_and_audit(
    db_client: TestClient, team: Team, source: dict[str, Any], seed: Seeder
) -> None:
    sid = source["id"]
    old = issue_key(db_client, team, sid)
    other_source = create_source(db_client, team, "elsewhere")
    foreign = issue_key(db_client, team, other_source["id"])
    assert rotate(db_client, team, sid, foreign["id"]).status_code == 404  # not this source's key
    assert rotate(db_client, team, sid, "a" * 24).status_code == 404
    assert rotate(db_client, team, sid, old["id"], grace_hours=999).status_code == 422
    assert rotate(db_client, team, sid, old["id"], grace_hours=-1).status_code == 422
    assert rotate(db_client, team, sid, old["id"], bogus=1).status_code == 422
    ok = rotate(db_client, team, sid, old["id"], grace_hours=1)
    assert ok.status_code == 201
    (entry,) = seed.audit(action="source.key_rotate")
    assert entry["details"]["previous_credential_id"] == old["id"]
    assert entry["details"]["replacement_credential_id"] == ok.json()["id"]
    assert old["api_key"] not in str(seed.audit())
    assert ok.json()["api_key"] not in str(seed.audit())
    db_client.delete(f"{API}/api-keys/{old['id']}", headers=team.tokens["admin"])
    assert rotate(db_client, team, sid, old["id"]).status_code == 409  # revoked keys can't rotate


def test_rotating_again_never_extends_an_existing_deadline(
    db_client: TestClient, team: Team, source: dict[str, Any]
) -> None:
    sid = source["id"]
    old = issue_key(db_client, team, sid)
    rotate(db_client, team, sid, old["id"], grace_hours=1)
    rotate(db_client, team, sid, old["id"], grace_hours=100)
    keys = {k["id"]: k for k in get_source(db_client, team, sid)["keys"]}
    expiry = datetime.fromisoformat(keys[old["id"]]["expires_at"])
    assert expiry - datetime.now(UTC) <= timedelta(hours=1)


def test_rotation_for_a_disabled_source_is_refused(
    db_client: TestClient, team: Team, source: dict[str, Any]
) -> None:
    old = issue_key(db_client, team, source["id"])
    db_client.patch(
        f"{API}/sources/{source['id']}", json={"status": "disabled"}, headers=team.tokens["admin"]
    )
    assert rotate(db_client, team, source["id"], old["id"]).status_code == 409


# --- isolation and secrets ---------------------------------------------------------------


def test_events_api_never_exposes_source_or_key_identity(
    db_client: TestClient, team: Team, source: dict[str, Any]
) -> None:
    key = issue_key(db_client, team, source["id"])["api_key"]
    ingest(db_client, key, [make_event(fingerprint="iso")])
    page = db_client.get(f"{API}/events", headers=team.tokens["viewer"]).json()
    text = str(page)
    for forbidden in ("source_id", "source_key_id", "key_hash", source["id"]):
        assert forbidden not in text
    detail = db_client.get(f"{API}/events/{page['items'][0]['id']}", headers=team.tokens["viewer"])
    assert "source_id" not in detail.text
    assert "source_key_id" not in detail.text


def test_key_values_never_reach_the_logs(
    db_client: TestClient, team: Team, source: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    issued = issue_key(db_client, team, source["id"])
    rotated = rotate(db_client, team, source["id"], issued["id"]).json()
    ingest(db_client, issued["api_key"], [make_event()])
    ingest(db_client, "soclite_deadbeef_" + "x" * 43, [make_event()])
    for secret in (issued["api_key"], rotated["api_key"]):
        assert secret not in caplog.text


def test_stored_keys_are_hashes_only(
    db_client: TestClient, team: Team, source: dict[str, Any], mongo_uri: str, db_name: str
) -> None:
    issued = issue_key(db_client, team, source["id"])
    with MongoClient[dict[str, Any]](mongo_uri) as c:
        doc = c[db_name].api_keys.find_one({"key_prefix": issued["key_prefix"]})
    assert doc is not None
    assert issued["api_key"] not in str(doc)
    assert len(doc["key_hash"]) == 64
