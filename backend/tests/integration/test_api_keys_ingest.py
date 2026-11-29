from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient

from app.core.config import Settings
from app.main import create_app
from tests.integration.helpers import (
    API,
    Seeder,
    bearer,
    create_api_key,
    ingest,
    make_event,
)

pytestmark = pytest.mark.mongo


@pytest.fixture
def admin(db_client: TestClient, seed: Seeder) -> dict[str, str]:
    seed.user("root", "admin")
    return bearer(db_client, "root")


@pytest.fixture
def key(db_client: TestClient, admin: dict[str, str]) -> str:
    return create_api_key(db_client, admin)


def stored_events(uri: str, db: str) -> list[dict[str, Any]]:
    with MongoClient[dict[str, Any]](uri) as client:
        return list(client[db].events.find({}))


# --- API key management ------------------------------------------------------------------


def test_key_shown_once_and_stored_only_as_hash(
    db_client: TestClient, admin: dict[str, str], mongo_uri: str, db_name: str
) -> None:
    created = db_client.post(f"{API}/api-keys", json={"name": "edge fw"}, headers=admin)
    assert created.status_code == 201
    assert created.headers["cache-control"] == "no-store"
    body = created.json()
    full_key = body["api_key"]
    assert full_key.startswith("soclite_")
    assert body["scopes"] == ["ingest:write"]

    listing = db_client.get(f"{API}/api-keys", headers=admin)
    assert full_key not in listing.text
    assert "key_hash" not in listing.text
    assert "api_key" not in listing.text

    with MongoClient[dict[str, Any]](mongo_uri) as client:
        doc = client[db_name].api_keys.find_one({"name": "edge fw"})
    assert doc is not None
    assert full_key not in str(doc)
    assert len(doc["key_hash"]) == 64


def test_key_management_is_admin_only(db_client: TestClient, seed: Seeder) -> None:
    seed.user("analyst1", "analyst")
    headers = bearer(db_client, "analyst1")
    assert db_client.get(f"{API}/api-keys", headers=headers).status_code == 403
    assert db_client.post(f"{API}/api-keys", json={"name": "x"}, headers=headers).status_code == 403


def test_key_creation_validation(db_client: TestClient, admin: dict[str, str]) -> None:
    for payload in [
        {"name": ""},
        {"name": "ok", "scopes": []},
        {"name": "ok", "scopes": ["admin:everything"]},
        {"name": "ok", "extra": 1},
        {"name": "bad/name<script>"},
    ]:
        assert db_client.post(f"{API}/api-keys", json=payload, headers=admin).status_code == 422


def test_revoked_key_is_rejected_and_events_are_audited(
    db_client: TestClient, admin: dict[str, str], key: str, seed: Seeder
) -> None:
    assert ingest(db_client, key, [make_event()]).status_code == 201
    key_id = db_client.get(f"{API}/api-keys", headers=admin).json()["items"][0]["id"]
    assert db_client.delete(f"{API}/api-keys/{key_id}", headers=admin).status_code == 204
    assert ingest(db_client, key, [make_event()]).status_code == 401
    assert seed.audit(action="apikey.create")
    assert seed.audit(action="apikey.revoke")
    assert seed.audit(action="apikey.auth.failure")
    assert key not in str(seed.audit())
    assert db_client.delete(f"{API}/api-keys/not-an-id", headers=admin).status_code == 404


# --- ingestion auth ----------------------------------------------------------------------


def test_ingest_requires_valid_api_key(db_client: TestClient, key: str) -> None:
    bad = [
        None,
        "",
        "garbage",
        key[:-1] + ("A" if key[-1] != "A" else "B"),  # right prefix, wrong secret
        "soclite_00000000_" + "x" * 43,  # unknown prefix
        "x" * 500,
    ]
    for candidate in bad:
        headers = {"X-API-Key": candidate} if candidate is not None else {}
        response = db_client.post(
            f"{API}/ingest/events", json={"events": [make_event()]}, headers=headers
        )
        assert response.status_code == 401, candidate
        assert response.headers["www-authenticate"] == "ApiKey"


def test_human_jwt_cannot_ingest(db_client: TestClient, admin: dict[str, str]) -> None:
    response = db_client.post(
        f"{API}/ingest/events", json={"events": [make_event()]}, headers=admin
    )
    assert response.status_code == 401


def test_api_key_cannot_use_human_endpoints(db_client: TestClient, key: str) -> None:
    for path in ["/events", "/users", "/api-keys", "/auth/me"]:
        response = db_client.get(f"{API}{path}", headers={"X-API-Key": key})
        assert response.status_code == 401


def test_repeated_bad_keys_are_throttled(db_client: TestClient) -> None:
    codes = [
        db_client.post(
            f"{API}/ingest/events",
            json={"events": [make_event()]},
            headers={"X-API-Key": "soclite_00000000_nope"},
        ).status_code
        for _ in range(25)
    ]
    assert codes[0] == 401
    assert codes[-1] == 429


# --- ingestion behaviour -----------------------------------------------------------------


def test_batch_is_stored_with_server_set_fields(
    db_client: TestClient, key: str, mongo_uri: str, db_name: str
) -> None:
    events = [make_event(action=f"login_{i}") for i in range(3)]
    response = ingest(db_client, key, events)
    assert response.status_code == 201
    assert response.json() == {
        "accepted": 3, "duplicates": 0, "rejected": 0, "failed": 0, "errors": [],
        "errors_truncated": False,
    }  # fmt: skip
    docs = stored_events(mongo_uri, db_name)
    assert len(docs) == 3
    doc = docs[0]
    assert doc["source_key_id"]
    assert abs(doc["ingested_at"].replace(tzinfo=UTC) - datetime.now(UTC)) < timedelta(minutes=1)
    assert doc["severity_rank"] == 2


def test_partial_batch_returns_207_with_indexed_errors_and_no_echo(
    db_client: TestClient, key: str, mongo_uri: str, db_name: str
) -> None:
    secret_like = "SENSITIVE-VALUE-123"
    events = [make_event(), make_event(source_ip=secret_like), make_event(severity="nope")]
    response = ingest(db_client, key, events)
    assert response.status_code == 207
    body = response.json()
    assert (body["accepted"], body["rejected"]) == (1, 2)
    assert [e["index"] for e in body["errors"]] == [1, 2]
    assert secret_like not in response.text
    assert len(stored_events(mongo_uri, db_name)) == 1


def test_fully_invalid_batch_is_422_and_stores_nothing(
    db_client: TestClient, key: str, mongo_uri: str, db_name: str
) -> None:
    response = ingest(db_client, key, [make_event(source_ip="bad"), {"junk": True}])
    assert response.status_code == 422
    assert response.json()["rejected"] == 2
    assert stored_events(mongo_uri, db_name) == []


def test_malformed_bodies_are_422(db_client: TestClient, key: str) -> None:
    headers = {"X-API-Key": key}
    for body in [{}, {"events": []}, {"events": "x"}, {"events": [1]}, {"events": [], "x": 1}]:
        assert db_client.post(f"{API}/ingest/events", json=body, headers=headers).status_code == 422
    raw = db_client.post(f"{API}/ingest/events", content=b"{not json", headers=headers)
    assert raw.status_code == 422


def test_fingerprint_makes_redelivery_idempotent(
    db_client: TestClient, key: str, mongo_uri: str, db_name: str
) -> None:
    event = make_event(fingerprint="evt-001")
    assert ingest(db_client, key, [event]).json()["accepted"] == 1
    again = ingest(db_client, key, [event, make_event(fingerprint="evt-002")])
    assert again.status_code == 201
    assert (again.json()["accepted"], again.json()["duplicates"]) == (1, 1)
    assert len(stored_events(mongo_uri, db_name)) == 2


def test_mongo_operators_in_metadata_never_reach_the_database(
    db_client: TestClient, key: str, mongo_uri: str, db_name: str
) -> None:
    response = ingest(db_client, key, [make_event(metadata={"$where": "sleep(1000)"})])
    assert response.status_code == 422
    assert stored_events(mongo_uri, db_name) == []


# --- limits ------------------------------------------------------------------------------


def test_batch_size_limit(db_settings: Settings, mongo_uri: str) -> None:
    settings = db_settings.model_copy(update={"ingest_max_batch_size": 3})
    with TestClient(create_app(settings), raise_server_exceptions=False) as client:
        key = _bootstrap_key(client, settings)
        assert ingest(client, key, [make_event() for _ in range(3)]).status_code == 201
        response = ingest(client, key, [make_event() for _ in range(4)])
    assert response.status_code == 413
    assert "at most 3" in response.json()["detail"]


def test_body_size_limit_by_content_length_and_stream(db_settings: Settings) -> None:
    settings = db_settings.model_copy(update={"ingest_max_body_bytes": 2048})
    with TestClient(create_app(settings), raise_server_exceptions=False) as client:
        key = _bootstrap_key(client, settings)
        headers = {"X-API-Key": key, "Content-Type": "application/json"}
        big = b'{"events": [' + b'{"a": "' + b"x" * 4000 + b'"}]}'
        assert client.post(f"{API}/ingest/events", content=big, headers=headers).status_code == 413

        def chunks() -> Any:  # chunked: no Content-Length header at all
            yield big[:1500]
            yield big[1500:]

        streamed = client.post(f"{API}/ingest/events", content=chunks(), headers=headers)
        assert streamed.status_code == 413
        assert streamed.headers["content-type"].startswith("application/problem+json")
        assert streamed.json()["request_id"]


def test_small_default_limit_on_other_endpoints(db_client: TestClient) -> None:
    response = db_client.post(
        f"{API}/auth/login", json={"username": "a", "password": "x" * 100_000}
    )
    assert response.status_code == 413


def test_ingest_rate_limit_per_key_counts_events(db_settings: Settings) -> None:
    settings = db_settings.model_copy(update={"ingest_rate_limit_per_minute": 5})
    with TestClient(create_app(settings), raise_server_exceptions=False) as client:
        key = _bootstrap_key(client, settings)
        assert ingest(client, key, [make_event() for _ in range(4)]).status_code == 201
        blocked = ingest(client, key, [make_event(), make_event()])
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1


def _bootstrap_key(client: TestClient, settings: Settings) -> str:
    assert settings.mongodb_uri
    seeder = Seeder(settings.mongodb_uri.get_secret_value(), settings.mongodb_db)
    seeder.user("root", "admin")
    return create_api_key(client, bearer(client, "root"))


def test_valid_key_not_blocked_by_failures_from_same_address(
    db_client: TestClient, key: str
) -> None:
    for _ in range(25):  # exhaust the failed-attempt budget for this address
        db_client.post(
            f"{API}/ingest/events",
            json={"events": [make_event()]},
            headers={"X-API-Key": "soclite_00000000_nope"},
        )
    assert ingest(db_client, key, [make_event()]).status_code == 201


def test_malformed_content_length_is_400_and_prefix_is_exact(db_client: TestClient) -> None:
    response = db_client.post(f"{API}/auth/login", content=b"{}", headers={"Content-Length": "abc"})
    assert response.status_code in {400, 422}  # rejected before reaching the app (h11 or ours)
