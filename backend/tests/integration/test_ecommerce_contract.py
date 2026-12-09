"""Contract tests for docs/ecommerce-integration-contract.md.

The event examples are read from the document, so it cannot drift from what the real ingestion API
accepts. Nothing here adds behaviour: these tests pin down the *existing* API as the contract
describes it (validation, idempotency, limits, and which documented events the detection rules see).
Synthetic payloads only; no real application has been tested (that is a later milestone).
"""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from bson import ObjectId
from fastapi.testclient import TestClient
from pymongo import MongoClient

from app.core.config import Settings
from app.main import create_app
from app.modules.detection.normalization import normalize_event
from app.modules.events.repository import to_document
from app.modules.events.schemas import EventIn
from tests.integration.conftest import Team
from tests.integration.helpers import API, Seeder, bearer, create_api_key, ingest

DOC = Path(__file__).resolve().parents[3] / "docs" / "ecommerce-integration-contract.md"
APPS = ["shop-web", "shop-api", "shop-admin"]
NAMES = [
    "login-success",
    "login-failure",
    "login-failure-burst",
    "password-reset-request",
    "account-registered",
    "suspicious-account-access",
    "session-anomaly",
    "unusual-checkout",
    "payment-failure",
    "coupon-abuse",
    "inventory-manipulation",
    "customer-resource-denied",
    "admin-action",
]


def example(name: str, *, index: int = 0) -> dict[str, Any]:
    match = re.search(
        rf"<!-- ecom-event: {re.escape(name)} -->\s*```json\n(.*?)\n```", DOC.read_text(), re.S
    )
    assert match, f"example {name!r} missing from the contract document"

    def now(m: re.Match[str]) -> str:
        return (datetime.now(UTC) - timedelta(seconds=int(m.group(1)))).isoformat()

    body = re.sub(r"\{\{NOW-(\d+)\}\}", now, match.group(1)).replace("{{INDEX}}", str(index))
    event: dict[str, Any] = json.loads(body)
    return event


def with_fingerprint(event: dict[str, Any], fingerprint: str) -> dict[str, Any]:
    return {**event, "fingerprint": fingerprint}


def test_the_document_has_every_example_and_nothing_stray() -> None:
    found = re.findall(r"<!-- ecom-event: ([a-z-]+) -->", DOC.read_text())
    assert sorted(found) == sorted(NAMES)


@pytest.mark.parametrize("name", NAMES)
def test_every_documented_example_is_a_valid_event(name: str) -> None:
    event = EventIn.model_validate(example(name))
    assert event.fingerprint  # the contract requires an idempotency key on every event
    assert event.source_app in APPS
    assert "raw" not in example(name)  # the contract says not to populate raw
    assert "@" not in json.dumps(example(name))  # and not to send email addresses


def _normalized(name: str) -> Any:
    event = EventIn.model_validate(example(name))
    doc = to_document(event, source_key_id=ObjectId(), ingested_at=datetime.now(UTC))
    normalized = normalize_event({**doc, "_id": ObjectId()})
    assert normalized is not None
    return normalized


@pytest.mark.parametrize(
    ("name", "failed_auth", "successful_auth", "denied"),
    [
        ("login-success", False, True, False),
        ("login-failure", True, False, False),
        ("login-failure-burst", True, False, False),
        ("password-reset-request", False, False, False),  # not a credential failure
        ("account-registered", False, False, False),  # must not look like a login success
        ("suspicious-account-access", False, True, False),
        ("session-anomaly", False, False, False),
        ("unusual-checkout", False, False, False),
        ("payment-failure", False, False, False),  # a declined card is not a failed login
        ("coupon-abuse", False, False, False),
        ("inventory-manipulation", False, False, False),
        ("customer-resource-denied", False, False, True),
        ("admin-action", False, False, False),
    ],
)
def test_documented_classification_of_each_example(
    name: str, failed_auth: bool, successful_auth: bool, denied: bool
) -> None:
    normalized = _normalized(name)
    assert normalized.is_failed_auth is failed_auth
    assert normalized.is_successful_auth is successful_auth
    assert normalized.is_denied is denied


def test_username_and_status_are_read_from_metadata_as_documented() -> None:
    normalized = _normalized("login-failure")
    assert normalized.username == "cust-48213"
    assert normalized.http_status == 401
    assert normalized.http_method == "POST"
    assert normalized.http_path == "/account/login"


def test_a_denial_marked_success_is_not_counted() -> None:
    event = example("customer-resource-denied") | {"outcome": "success"}
    doc = to_document(
        EventIn.model_validate(event), source_key_id=ObjectId(), ingested_at=datetime.now(UTC)
    )
    normalized = normalize_event({**doc, "_id": ObjectId()})
    assert normalized is not None
    assert normalized.is_denied is False


# --- the real API (needs MongoDB) ---------------------------------------------------------------


def _source_key(client: TestClient, admin: dict[str, str], name: str = "techstore-test") -> str:
    source = client.post(
        f"{API}/sources",
        json={"name": name, "kind": "webhook", "allowed_apps": APPS},
        headers=admin,
    ).json()
    created = client.post(f"{API}/sources/{source['id']}/keys", json={"name": "k"}, headers=admin)
    assert created.status_code == 201, created.text
    return str(created.json()["api_key"])


@pytest.fixture
def shop_key(db_client: TestClient, team: Team) -> str:
    return _source_key(db_client, team.tokens["admin"])


def _fresh(name: str, tag: str) -> dict[str, Any]:
    return with_fingerprint(example(name), f"contract:{tag}")


def _stored(seed: Seeder) -> list[dict[str, Any]]:
    uri, db = seed._uri, seed._db
    with MongoClient[dict[str, Any]](uri) as client:
        return list(client[db].events.find({}))


@pytest.mark.mongo
def test_all_examples_are_accepted_once_and_replays_are_duplicates(
    db_client: TestClient, shop_key: str, seed: Seeder
) -> None:
    batch = [_fresh(n, n) for n in NAMES]
    first = ingest(db_client, shop_key, batch)
    assert first.status_code == 201, first.text
    assert first.json()["accepted"] == len(NAMES)
    replay = ingest(db_client, shop_key, batch)
    assert replay.status_code == 201
    assert replay.json()["accepted"] == 0
    assert replay.json()["duplicates"] == len(NAMES)
    assert len(_stored(seed)) == len(NAMES)


@pytest.mark.mongo
def test_the_first_copy_wins_and_a_missing_fingerprint_is_stored_again(
    db_client: TestClient, shop_key: str, seed: Seeder
) -> None:
    original = _fresh("login-failure", "same")
    changed = original | {"description": "Something else entirely", "severity": "critical"}
    ingest(db_client, shop_key, [original])
    again = ingest(db_client, shop_key, [changed])
    assert again.json()["duplicates"] == 1
    docs = [d for d in _stored(seed) if d.get("fingerprint") == "contract:same"]
    assert len(docs) == 1
    assert docs[0]["description"] == original["description"]  # a retry is never applied twice

    bare = {k: v for k, v in original.items() if k != "fingerprint"}
    assert ingest(db_client, shop_key, [bare, bare]).json()["accepted"] == 2  # why it is required


@pytest.mark.mongo
def test_idempotency_is_per_key_not_per_source(
    db_client: TestClient, team: Team, shop_key: str
) -> None:
    other = _source_key(db_client, team.tokens["admin"], name="techstore-staging")
    event = _fresh("login-success", "shared")
    assert ingest(db_client, shop_key, [event]).json()["accepted"] == 1
    assert ingest(db_client, other, [event]).json()["accepted"] == 1  # different key, stored again


@pytest.mark.mongo
def test_partial_batch_returns_207_with_locations_but_never_values(
    db_client: TestClient, shop_key: str
) -> None:
    good = _fresh("login-failure", "p1")
    bad = _fresh("payment-failure", "p2")
    bad["metadata"]["cart.id"] = "SECRET-CART-VALUE"
    response = ingest(db_client, shop_key, [good, bad])
    assert response.status_code == 207
    body = response.json()
    assert (body["accepted"], body["rejected"]) == (1, 1)
    assert body["errors"][0]["index"] == 1
    assert "SECRET-CART-VALUE" not in response.text
    assert "'.'" in body["errors"][0]["errors"][0]["msg"]


@pytest.mark.mongo
@pytest.mark.parametrize(
    ("label", "mutate", "location"),
    [
        ("unknown top-level field", lambda e: e.update(user_id="cust-1"), "user_id"),
        ("naive timestamp", lambda e: e.update(timestamp="2026-12-01T10:15:00"), "timestamp"),
        (
            "timestamp in the future",
            lambda e: e.update(timestamp=(datetime.now(UTC) + timedelta(minutes=10)).isoformat()),
            "timestamp",
        ),
        ("missing source_ip", lambda e: e.pop("source_ip"), "source_ip"),
        ("not an ip", lambda e: e.update(source_ip="unknown"), "source_ip"),
        ("action with a space", lambda e: e.update(action="login failed"), "action"),
        ("app outside allow-list", lambda e: e.update(source_app="postgres"), "source_app"),
        ("dollar key", lambda e: e["metadata"].update({"$where": "x"}), "metadata"),
        ("long string", lambda e: e["metadata"].update(reason="x" * 1025), "metadata"),
        ("bad fingerprint", lambda e: e.update(fingerprint="has space"), "fingerprint"),
    ],
)
def test_documented_rejections(
    db_client: TestClient,
    shop_key: str,
    label: str,
    mutate: Any,
    location: str,
) -> None:
    event = _fresh("login-failure", "r-" + re.sub(r"\W+", "-", label))
    mutate(event)
    response = ingest(db_client, shop_key, [event])
    assert response.status_code == 422, (label, response.text)
    assert response.json()["rejected"] == 1
    assert location in {
        str(p) for e in response.json()["errors"] for f in e["errors"] for p in f["loc"]
    }


@pytest.mark.mongo
def test_case_is_normalized_for_action_and_app(
    db_client: TestClient, shop_key: str, seed: Seeder
) -> None:
    event = _fresh("login-success", "case") | {"action": "LOGIN", "source_app": "Shop-Web"}
    assert ingest(db_client, shop_key, [event]).status_code == 201
    doc = next(d for d in _stored(seed) if d["fingerprint"] == "contract:case")
    assert (doc["action"], doc["source_app"]) == ("login", "shop-web")


@pytest.mark.mongo
def test_offsets_are_stored_as_utc(db_client: TestClient, shop_key: str, seed: Seeder) -> None:
    moment = datetime.now(UTC) - timedelta(minutes=1)
    local = moment.astimezone(timezone_plus_two()).isoformat()
    event = _fresh("login-success", "tz") | {"timestamp": local}
    assert ingest(db_client, shop_key, [event]).status_code == 201
    doc = next(d for d in _stored(seed) if d["fingerprint"] == "contract:tz")
    assert abs(doc["timestamp"].replace(tzinfo=UTC) - moment) < timedelta(seconds=1)


def timezone_plus_two() -> Any:
    from datetime import timezone

    return timezone(timedelta(hours=2))


@pytest.mark.mongo
def test_envelope_limits_and_authentication(db_client: TestClient, shop_key: str) -> None:
    many = [_fresh("login-success", f"b{i}") for i in range(501)]
    assert ingest(db_client, shop_key, many).status_code == 413
    assert ingest(db_client, shop_key, []).status_code == 422
    no_key = db_client.post(f"{API}/ingest/events", json={"events": [example("login-success")]})
    assert no_key.status_code == 401
    assert no_key.headers["www-authenticate"] == "ApiKey"
    bearer_only = db_client.post(
        f"{API}/ingest/events",
        json={"events": [example("login-success")]},
        headers={"Authorization": "Bearer not-a-key"},
    )
    assert bearer_only.status_code == 401  # the header is X-API-Key, as documented


@pytest.mark.mongo
def test_a_disabled_source_looks_like_a_bad_key(
    db_client: TestClient, team: Team, shop_key: str
) -> None:
    admin = team.tokens["admin"]
    source = db_client.get(f"{API}/sources", headers=admin).json()["items"][0]
    disabled = db_client.patch(
        f"{API}/sources/{source['id']}", json={"status": "disabled"}, headers=admin
    )
    assert disabled.status_code == 200, disabled.text
    refused = ingest(db_client, shop_key, [_fresh("login-success", "d1")])
    assert refused.status_code == 401


@pytest.mark.mongo
def test_the_key_cannot_read_anything(db_client: TestClient, shop_key: str) -> None:
    for path in ("/events", "/alerts", "/sources"):
        response = db_client.get(f"{API}{path}", headers={"X-API-Key": shop_key})
        assert response.status_code == 401, path


@pytest.mark.mongo
def test_rate_limit_counts_events_and_sets_retry_after(db_settings: Settings, seed: Seeder) -> None:
    settings = db_settings.model_copy(update={"ingest_rate_limit_per_minute": 5})
    with TestClient(create_app(settings), raise_server_exceptions=False) as client:
        seed.user("root", "admin")
        key = create_api_key(client, bearer(client, "root"))
        assert (
            ingest(client, key, [_fresh("login-success", f"l{i}") for i in range(5)]).status_code
            == 201
        )
        blocked = ingest(client, key, [_fresh("login-success", "l-extra")])
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1
    assert blocked.headers["content-type"].startswith("application/problem+json")


@pytest.mark.mongo
def test_documented_events_reach_the_real_detection_rules(
    db_client: TestClient, team: Team, shop_key: str
) -> None:
    failures = [
        with_fingerprint(example("login-failure-burst", index=i), f"contract:bf:{i}")
        for i in range(25)
    ]
    denials = [
        with_fingerprint(example("customer-resource-denied", index=i), f"contract:den:{i}")
        for i in range(12)
    ]
    # Business events from the same sender must not create authentication alerts of their own.
    shopping = [
        _fresh(n, n)
        for n in (
            "account-registered",
            "password-reset-request",
            "payment-failure",
            "coupon-abuse",
            "inventory-manipulation",
            "unusual-checkout",
            "admin-action",
        )
    ]
    for batch in (failures, denials, shopping):
        assert ingest(db_client, shop_key, batch).status_code == 201

    run = db_client.post(f"{API}/detection/run", headers=team.tokens["admin"])
    assert run.status_code == 200, run.text
    alerts = db_client.get(f"{API}/alerts?limit=100", headers=team.tokens["viewer"]).json()["items"]
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for alert in alerts:
        by_rule.setdefault(alert["rule_key"], []).append(alert)

    assert "auth.repeated_failed_login" in by_rule
    assert "auth.brute_force" in by_rule
    assert "access.repeated_denied" in by_rule
    assert any("203.0.113.77" in a["entities"]["ips"] for a in by_rule["auth.brute_force"])
    assert any("203.0.113.66" in a["entities"]["ips"] for a in by_rule["access.repeated_denied"])
    # The other shopping events came from 198.51.100.88 / .90 / .200 and alert nothing.
    quiet = {"198.51.100.88", "203.0.113.90", "203.0.113.200"}
    alerted_ips = {ip for a in alerts for ip in a["entities"]["ips"]}
    assert not quiet & alerted_ips, alerted_ips
    # Since Day 24 the documented "unusual checkout" (a flagged order, no repeated-failure reason)
    # is the one example that alerts: one medium e-commerce alert, nothing else from 203.0.113.45.
    from_45 = [a for a in alerts if "203.0.113.45" in a["entities"]["ips"]]
    assert [a["rule_key"] for a in from_45] == ["ecommerce.checkout_flagged"]
    assert from_45[0]["severity"] == "medium"
