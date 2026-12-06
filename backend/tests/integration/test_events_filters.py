"""Day 14 event filters through the real API and a real MongoDB (ADR-0016 section 4)."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API, create_api_key, ingest, make_event

pytestmark = pytest.mark.mongo

BASE = datetime(2026, 11, 1, 10, 0, tzinfo=UTC)
WINDOW = {"from": "2026-11-01T00:00:00Z", "to": "2026-11-02T00:00:00Z"}


def at(minute: int) -> str:
    return (BASE + timedelta(minutes=minute)).isoformat().replace("+00:00", "Z")


def web(minute: int, path: str, status: int, **meta: Any) -> dict[str, Any]:
    return make_event(
        timestamp=at(minute),
        category="web",
        action="http_request",
        outcome="failure" if status >= 400 else "success",
        severity="low" if status >= 400 else "info",
        description=f"GET {path} {status}",
        source_app="nginx",
        fingerprint=f"w-{minute}",
        metadata={
            "method": "GET",
            "path": path,
            "status_code": status,
            "host": "shop.test",
            **meta,
        },
    )


@pytest.fixture
def loaded(db_client: TestClient, team: Team) -> None:
    key = create_api_key(db_client, team.tokens["admin"])
    events = [
        web(0, "/", 200),
        web(1, "/admin", 404),
        web(2, "/admin/login", 404),
        web(3, "/admin/login.php", 403),
        web(4, "/administrator", 404),
        web(5, "/a.c", 500),
        web(6, "/abc", 404, host="other.test", method="POST"),
        web(7, "/search", 200, username="alice"),
        make_event(timestamp=at(8), fingerprint="auth-1", metadata={"username": "alice"}),
        make_event(timestamp=at(9), fingerprint="auth-2", metadata={"username": "bob"}),
    ]
    assert ingest(db_client, key, events).status_code == 201


def search(client: TestClient, team: Team, **params: Any) -> Any:
    return client.get(f"{API}/events", params=params, headers=team.tokens["viewer"])


def paths(client: TestClient, team: Team, **params: Any) -> list[str]:
    response = search(client, team, limit=200, **{**WINDOW, **params})
    assert response.status_code == 200, response.text
    items = response.json()["items"]
    return sorted(e["metadata"].get("path", e["metadata"].get("username")) for e in items)


def test_status_code_and_class(db_client: TestClient, team: Team, loaded: None) -> None:
    assert paths(db_client, team, status_code=404) == [
        "/abc", "/admin", "/admin/login", "/administrator"]  # fmt: skip
    assert paths(db_client, team, status_code=403) == ["/admin/login.php"]
    assert len(paths(db_client, team, status_class=4)) == 5
    assert paths(db_client, team, status_class=5) == ["/a.c"]
    assert len(paths(db_client, team, status_class=2)) == 2
    assert paths(db_client, team, status_class=3) == []


def test_exact_path_method_and_host(db_client: TestClient, team: Team, loaded: None) -> None:
    assert paths(db_client, team, path="/admin") == ["/admin"]  # not /admin/login
    assert paths(db_client, team, method="post") == ["/abc"]  # lower case accepted
    assert paths(db_client, team, host="OTHER.test") == ["/abc"]  # host is lower-cased
    assert len(paths(db_client, team, method="GET")) == 7


def test_a_prefix_matches_what_starts_with_it(
    db_client: TestClient, team: Team, loaded: None
) -> None:
    assert paths(db_client, team, path_prefix="/admin") == [
        "/admin", "/admin/login", "/admin/login.php", "/administrator"]  # fmt: skip
    assert paths(db_client, team, path_prefix="/admin/") == ["/admin/login", "/admin/login.php"]
    assert paths(db_client, team, path_prefix="/admin", status_code=404) == [
        "/admin", "/admin/login", "/administrator"]  # fmt: skip


def test_regex_characters_in_a_prefix_are_literal(
    db_client: TestClient, team: Team, loaded: None
) -> None:
    assert paths(db_client, team, path_prefix="/a.c") == ["/a.c"]  # a regex would also match /abc
    assert paths(db_client, team, path_prefix="/a.*") == []
    assert paths(db_client, team, path_prefix="^/admin") == []
    assert paths(db_client, team, path_prefix="/admin|/abc") == []


def test_username_applies_to_both_web_and_authentication_events(
    db_client: TestClient, team: Team, loaded: None
) -> None:
    got = search(db_client, team, username="alice", **WINDOW).json()["items"]
    assert sorted(e["category"] for e in got) == ["authentication", "web"]
    assert len(search(db_client, team, username="bob", **WINDOW).json()["items"]) == 1


def test_web_filters_imply_the_web_category(
    db_client: TestClient, team: Team, loaded: None
) -> None:
    items = search(db_client, team, limit=200, status_class=4, **WINDOW).json()["items"]
    assert {e["category"] for e in items} == {"web"}
    assert search(db_client, team, status_code=404, category="web", **WINDOW).status_code == 200
    refused = search(db_client, team, status_code=404, category="authentication", **WINDOW)
    assert refused.status_code == 422


def test_filters_combine_with_the_existing_ones_and_with_paging(
    db_client: TestClient, team: Team, loaded: None
) -> None:
    first = search(db_client, team, status_class=4, limit=2, **WINDOW).json()
    assert len(first["items"]) == 2 and first["next_cursor"]  # noqa: PT018
    seen = [e["id"] for e in first["items"]]
    cursor = first["next_cursor"]
    while cursor:
        page = search(db_client, team, status_class=4, limit=2, cursor=cursor, **WINDOW).json()
        seen += [e["id"] for e in page["items"]]
        cursor = page["next_cursor"]
    assert len(seen) == len(set(seen)) == 5
    both = search(
        db_client, team, status_class=4, severity="low", source_ip="203.0.113.10", **WINDOW
    )
    assert len(both.json()["items"]) == 5


def test_the_default_response_is_unchanged_without_the_new_filters(
    db_client: TestClient, team: Team, loaded: None
) -> None:
    assert len(search(db_client, team, limit=200).json()["items"]) == 10  # no window needed


@pytest.mark.parametrize(
    "params",
    [
        {"status_code": 404},  # no 'from'
        {"status_code": 404, "from": "2026-10-01T00:00:00Z", "to": "2026-11-01T00:00:00Z"},  # >7d
        {"path": "/x", "from": "2020-01-01T00:00:00Z"},  # open-ended and far in the past
        {"username": "alice"},
        {"status_code": 99, **WINDOW},
        {"status_code": 600, **WINDOW},
        {"status_class": 0, **WINDOW},
        {"status_class": 6, **WINDOW},
        {"status_code": 404, "status_class": 4, **WINDOW},
        {"path": "/a", "path_prefix": "/a", **WINDOW},
        {"method": "GET /", **WINDOW},
        {"method": "get\nx", **WINDOW},
        {"host": "a b", **WINDOW},
        {"host": "x" * 300, **WINDOW},
        {"path": "/a\x00b", **WINDOW},
        {"path_prefix": "x" * 2049, **WINDOW},
        {"path_prefix": "\U0010ffff", **WINDOW},
        {"path": "", **WINDOW},
        {"username": "a\nb", **WINDOW},
        {"mystery": "x", **WINDOW},
    ],
)
def test_invalid_or_unbounded_metadata_filters_are_a_422(
    db_client: TestClient, team: Team, params: dict[str, Any]
) -> None:
    assert search(db_client, team, **params).status_code == 422


def test_a_window_of_exactly_seven_days_is_allowed(db_client: TestClient, team: Team) -> None:
    window = {"from": "2026-11-01T00:00:00Z", "to": "2026-11-08T00:00:00Z"}
    assert search(db_client, team, status_code=404, **window).status_code == 200


@pytest.mark.parametrize(
    "params",
    [
        {"path": '{"$ne": null}'},
        {"path": "$where"},
        {"path_prefix": "/admin' || '1'=='1"},
        {"status_code": "404 || 1"},
        {"host": "shop.test|other.test"},
        {"username": "alice' || true"},
        {"path[$ne]": "/"},
        {"metadata.path": "/admin"},
    ],
)
def test_injection_attempts_never_widen_the_result(
    db_client: TestClient, team: Team, loaded: None, params: dict[str, Any]
) -> None:
    response = search(db_client, team, limit=200, **WINDOW, **params)
    assert response.status_code == 422 or response.json()["items"] == []


def test_viewers_can_use_every_new_filter(db_client: TestClient, team: Team, loaded: None) -> None:
    assert search(db_client, team, path_prefix="/", status_class=4, method="GET", host="shop.test",
                  **WINDOW).status_code == 200  # fmt: skip
