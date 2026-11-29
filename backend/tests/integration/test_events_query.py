from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.integration.helpers import (
    API,
    Seeder,
    bearer,
    create_api_key,
    ingest,
    make_event,
)

pytestmark = pytest.mark.mongo

BASE = datetime(2026, 11, 1, 10, 0, tzinfo=UTC)


def at(minutes: int) -> str:
    return (BASE + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")


@pytest.fixture
def viewer(db_client: TestClient, seed: Seeder) -> dict[str, str]:
    seed.user("viewer1", "viewer")
    return bearer(db_client, "viewer1")


@pytest.fixture
def loaded(db_client: TestClient, seed: Seeder) -> None:
    seed.user("root", "admin")
    key = create_api_key(db_client, bearer(db_client, "root"))
    events = [
        make_event(timestamp=at(0), severity="info", category="system", action="startup",
                   source_app="agent", source_ip="198.51.100.1", outcome="success"),
        make_event(timestamp=at(1), severity="low", category="web", action="http_request",
                   source_app="nginx", source_ip="203.0.113.1"),
        make_event(timestamp=at(2), severity="medium", category="authentication",
                   action="ssh_login", source_app="sshd", source_ip="203.0.113.2"),
        make_event(timestamp=at(3), severity="high", category="authentication",
                   action="ssh_login", source_app="sshd", source_ip="203.0.113.2"),
        make_event(timestamp=at(4), severity="critical", category="network",
                   action="port_scan", source_app="ids", source_ip="203.0.113.3",
                   destination_ip=None),
    ]  # fmt: skip
    assert ingest(db_client, key, events).status_code == 201


def get(client: TestClient, headers: dict[str, str], **params: Any) -> Any:
    return client.get(f"{API}/events", params=params, headers=headers)


def actions(response: Any) -> list[str]:
    return [item["action"] for item in response.json()["items"]]


@pytest.mark.usefixtures("loaded")
def test_default_listing_is_newest_first(db_client: TestClient, viewer: dict[str, str]) -> None:
    response = get(db_client, viewer)
    assert response.status_code == 200
    assert actions(response) == ["port_scan", "ssh_login", "ssh_login", "http_request", "startup"]
    assert response.json()["next_cursor"] is None
    item = response.json()["items"][0]
    assert {"id", "timestamp", "ingested_at", "severity", "metadata"} <= set(item)
    assert "raw" not in item
    assert not {"_id", "severity_rank", "source_key_id", "fingerprint"} & set(item)


@pytest.mark.usefixtures("loaded")
def test_filters(db_client: TestClient, viewer: dict[str, str]) -> None:
    assert actions(get(db_client, viewer, severity="critical")) == ["port_scan"]
    assert len(get(db_client, viewer, severity=["low", "high"]).json()["items"]) == 2
    assert len(get(db_client, viewer, min_severity="high").json()["items"]) == 2
    assert len(get(db_client, viewer, category="authentication").json()["items"]) == 2
    assert actions(get(db_client, viewer, action="startup")) == ["startup"]
    assert actions(get(db_client, viewer, source_ip="203.0.113.3")) == ["port_scan"]
    assert len(get(db_client, viewer, source_app="sshd").json()["items"]) == 2
    assert actions(get(db_client, viewer, outcome="success")) == ["startup"]
    assert actions(get(db_client, viewer, destination_ip="198.51.100.5", category="web")) == [
        "http_request"
    ]
    combined = get(db_client, viewer, category="authentication", min_severity="high")
    assert len(combined.json()["items"]) == 1


@pytest.mark.usefixtures("loaded")
def test_time_range_is_inclusive_start_exclusive_end(
    db_client: TestClient, viewer: dict[str, str]
) -> None:
    response = get(db_client, viewer, **{"from": at(1), "to": at(3)}, sort="timestamp")
    assert actions(response) == ["http_request", "ssh_login"]
    # '+' in an offset must survive URL encoding (httpx encodes params).
    offset = (BASE + timedelta(minutes=2)).astimezone(timezone_plus2()).isoformat()
    assert len(get(db_client, viewer, **{"from": offset}).json()["items"]) == 3


def timezone_plus2() -> Any:
    from datetime import timezone

    return timezone(timedelta(hours=2))


@pytest.mark.usefixtures("loaded")
def test_cursor_pagination_covers_everything_exactly_once(
    db_client: TestClient, viewer: dict[str, str]
) -> None:
    for sort in ("-timestamp", "timestamp"):
        seen: list[str] = []
        cursor = None
        pages = 0
        while True:
            params: dict[str, Any] = {"limit": 2, "sort": sort}
            if cursor:
                params["cursor"] = cursor
            body = get(db_client, viewer, **params).json()
            seen += [i["id"] for i in body["items"]]
            pages += 1
            cursor = body["next_cursor"]
            if not cursor:
                break
        assert pages == 3
        assert len(seen) == len(set(seen)) == 5


def test_pagination_with_identical_timestamps(db_client: TestClient, seed: Seeder) -> None:
    seed.user("root", "admin")
    admin = bearer(db_client, "root")
    key = create_api_key(db_client, admin)
    assert (
        ingest(db_client, key, [make_event(timestamp=at(0)) for _ in range(7)]).status_code == 201
    )
    seen: set[str] = set()
    cursor = None
    while True:
        params: dict[str, Any] = {"limit": 3}
        if cursor:
            params["cursor"] = cursor
        body = get(db_client, admin, **params).json()
        seen |= {i["id"] for i in body["items"]}
        cursor = body["next_cursor"]
        if not cursor:
            break
    assert len(seen) == 7  # tie-break on _id: nothing skipped or repeated


@pytest.mark.usefixtures("loaded")
def test_invalid_queries_are_422(db_client: TestClient, viewer: dict[str, str]) -> None:
    bad: list[dict[str, Any]] = [
        {"limit": 0},
        {"limit": 201},
        {"limit": "abc"},
        {"severity": "bogus"},
        {"min_severity": "bogus"},
        {"category": "weather"},
        {"source_ip": "nope"},
        {"source_ip": "1.2.3.4/8"},
        {"action": "Has Space"},
        {"sort": "severity"},
        {"sort": "-timestamp; drop"},
        {"from": "2026-11-01T10:00:00"},  # naive
        {"from": "garbage"},
        {"from": at(5), "to": at(1)},
        {"cursor": "not-a-cursor"},
        {"cursor": "x" * 500},
        {"unknown_param": "1"},
        {"source_app": {"$ne": "x"}},
        {"source_app": "$ne"},
        {"severity": ["info"] * 6},
    ]
    for params in bad:
        assert get(db_client, viewer, **params).status_code == 422, params
    # Bracket/operator-style parameters are unknown fields, not Mongo operators.
    assert db_client.get(f"{API}/events?source_ip[$ne]=1", headers=viewer).status_code == 422


@pytest.mark.usefixtures("loaded")
def test_cursor_from_other_sort_rejected(db_client: TestClient, viewer: dict[str, str]) -> None:
    cursor = get(db_client, viewer, limit=1).json()["next_cursor"]
    assert get(db_client, viewer, cursor=cursor, sort="timestamp").status_code == 422


@pytest.mark.usefixtures("loaded")
def test_get_event_includes_raw(db_client: TestClient, viewer: dict[str, str]) -> None:
    item = get(db_client, viewer, limit=1).json()["items"][0]
    detail = db_client.get(f"{API}/events/{item['id']}", headers=viewer)
    assert detail.status_code == 200
    assert "raw" in detail.json()
    for bad_id in ["zzz", "507f1f77bcf86cd799439011"]:
        assert db_client.get(f"{API}/events/{bad_id}", headers=viewer).status_code == 404


@pytest.mark.usefixtures("loaded")
def test_events_require_authentication_and_a_known_role(db_client: TestClient) -> None:
    assert db_client.get(f"{API}/events").status_code == 401


@pytest.mark.usefixtures("loaded")
def test_stored_content_is_returned_as_inert_data(
    db_client: TestClient, viewer: dict[str, str], seed: Seeder
) -> None:
    key = create_api_key(db_client, bearer(db_client, "root"), name="second")
    payload = "<script>alert(1)</script>"
    assert (
        ingest(db_client, key, [make_event(description=payload, action="xss_probe")]).status_code
        == 201
    )
    response = get(db_client, viewer, action="xss_probe")
    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["items"][0]["description"] == payload  # data, never interpreted
