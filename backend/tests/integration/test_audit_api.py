"""GET /api/v1/audit: admin-only, read-only, filtered, keyset-paginated, secret-free (ADR-0016)."""

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from pymongo.errors import PyMongoError

from app.modules.audit.repository import AuditRepository
from tests.integration.conftest import Team
from tests.integration.helpers import API, Seeder

pytestmark = pytest.mark.mongo

URL = f"{API}/audit"
BASE = datetime(2026, 11, 1, 10, 0, tzinfo=UTC)
ALLOWED_FIELDS = {
    "id", "ts", "actor_id", "actor_role", "action", "outcome", "target_type", "target_id",
    "ip", "request_id", "details",
}  # fmt: skip


def record(minute: int, **extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "ts": BASE + timedelta(minutes=minute),
        "actor_id": "system",
        "actor_role": None,
        "action": "user.update",
        "outcome": "success",
        "target_type": "user",
        "target_id": "t1",
        "ip": "203.0.113.5",
        "request_id": f"req-{minute}",
        "details": {},
    }
    base.update(extra)
    return base


def get(client: TestClient, team: Team, **params: Any) -> Any:
    return client.get(URL, params=params, headers=team.tokens["admin"])


def all_pages(client: TestClient, team: Team, **params: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cursor = None
    for _ in range(100):
        page = get(client, team, **params, **({"cursor": cursor} if cursor else {})).json()
        items += page["items"]
        cursor = page["next_cursor"]
        if cursor is None:
            return items
    raise AssertionError("pagination did not terminate")


@pytest.fixture
def seeded(seed: Seeder, team: Team) -> None:
    _ = team
    seed.insert_audit(
        [record(i, action="user.update" if i % 2 else "auth.login.failure",
                outcome="success" if i % 3 else "failure",
                actor_id="a" * 24 if i % 5 == 0 else "system", ip=f"203.0.113.{i % 7}")
         for i in range(1, 121)]
    )  # fmt: skip


# --- authorization -----------------------------------------------------------------------------


def test_only_an_admin_can_read(db_client: TestClient, team: Team, seed: Seeder) -> None:
    assert db_client.get(URL).status_code == 401
    for role in ("viewer", "analyst", "analyst2"):
        assert db_client.get(URL, headers=team.tokens[role]).status_code == 403, role
    assert db_client.get(URL, headers=team.tokens["admin"]).status_code == 200
    # The refusals are themselves audited, by the existing authorization dependency.
    assert len(seed.audit(action="authz.denied")) == 3


def test_the_endpoint_is_read_only(db_client: TestClient, team: Team) -> None:
    for method in ("post", "put", "patch", "delete"):
        status = db_client.request(method.upper(), URL, json={}, headers=team.tokens["admin"])
        assert status.status_code == 405, method
    spec = db_client.get("/openapi.json").json()
    assert sorted(spec["paths"]["/api/v1/audit"]) == ["get"]


def test_the_repository_has_no_way_to_change_or_remove_a_record() -> None:
    public = {n for n in dir(AuditRepository) if not n.startswith("_")}
    assert public == {"insert", "find_page"}


# --- pagination --------------------------------------------------------------------------------


def test_paging_visits_every_record_once_newest_first(
    db_client: TestClient, team: Team, seeded: None
) -> None:
    page = get(db_client, team, limit=50).json()
    assert len(page["items"]) == 50
    assert page["next_cursor"]
    items = all_pages(db_client, team, limit=50, action="user.update")
    ids = [i["id"] for i in items]
    assert len(ids) == len(set(ids)) == 60
    stamps = [i["ts"] for i in items]
    assert stamps == sorted(stamps, reverse=True)


def test_ascending_order_and_a_cursor_for_the_other_order_is_refused(
    db_client: TestClient, team: Team, seeded: None
) -> None:
    items = all_pages(db_client, team, limit=25, sort="ts", action="auth.login.failure")
    stamps = [i["ts"] for i in items]
    assert stamps == sorted(stamps)
    assert len(stamps) == 60
    cursor = get(db_client, team, limit=5).json()["next_cursor"]
    assert get(db_client, team, limit=5, sort="ts", cursor=cursor).status_code == 422


def test_records_with_the_same_timestamp_are_neither_skipped_nor_repeated(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    seed.insert_audit([record(1, request_id=f"same-{i}") for i in range(30)])
    items = all_pages(db_client, team, limit=7, action="user.update")
    assert sorted(i["request_id"] for i in items) == sorted(f"same-{i}" for i in range(30))


@pytest.mark.parametrize("cursor", ["x", "!!!!", "e30", "a" * 201])
def test_a_malformed_cursor_is_a_422(db_client: TestClient, team: Team, cursor: str) -> None:
    assert get(db_client, team, cursor=cursor).status_code == 422


# --- filters -----------------------------------------------------------------------------------


def test_each_filter_narrows_the_result(db_client: TestClient, team: Team, seeded: None) -> None:
    def n(**params: Any) -> int:
        return len(all_pages(db_client, team, limit=200, **params))

    assert n(action="user.update") == 60
    assert n(outcome="failure") == 40
    assert n(actor_id="a" * 24) == 24
    assert n(ip="203.0.113.3") == len([i for i in range(1, 121) if i % 7 == 3])
    assert n(request_id="req-7") == 1
    assert n(target_type="user", target_id="t1") == 120
    assert n(target_id="nothing") == 0
    window = {"from": (BASE + timedelta(minutes=10)).isoformat(),
              "to": (BASE + timedelta(minutes=20)).isoformat()}  # fmt: skip
    assert n(**window) == 10  # from inclusive, to exclusive
    assert n(**window, action="user.update") == 5


@pytest.mark.parametrize(
    "params",
    [
        {"from": "2026-11-01T10:00:00"},  # no timezone
        {"from": "2026-11-02T00:00:00Z", "to": "2026-11-01T00:00:00Z"},
        {"from": "2026-11-01T00:00:00Z", "to": "2026-11-01T00:00:00Z"},
        {"limit": 0},
        {"limit": 201},
        {"sort": "action"},
        {"outcome": "maybe"},
        {"actor_id": "not-an-id"},
        {"ip": "999.1.1.1"},
        {"unknown": "x"},
    ],
)
def test_invalid_parameters_are_rejected(
    db_client: TestClient, team: Team, params: dict[str, Any]
) -> None:
    assert get(db_client, team, **params).status_code == 422


# --- injection -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "params",
    [
        {"action": ".*"},  # a regex would match everything
        {"action": "user.*"},
        {"action[$ne]": "x"},
        {"actor_id": '{"$ne": null}'},
        {"outcome": "success' || '1'=='1"},
        {"ip": "203.0.113.5' || true"},
        {"target_id": "t1$"},
        {"request_id": "req-1|req-2"},
        {"target_type": "user\nadmin"},
    ],
)
def test_operator_and_pattern_injection_never_widens_the_result(
    db_client: TestClient, team: Team, seeded: None, params: dict[str, Any]
) -> None:
    response = get(db_client, team, **params)
    assert response.status_code == 422 or response.json()["items"] == []


def test_a_dotted_action_is_matched_literally_not_as_a_pattern(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    seed.insert_audit([record(1, action="auth.login.failure")])
    assert get(db_client, team, action="auth.login.failure").json()["items"]
    for lookalike in ("auth_login_failure", "authxloginxfailure", "a.th", "auth.login"):
        assert get(db_client, team, action=lookalike).json()["items"] == [], lookalike


# --- secret exposure ---------------------------------------------------------------------------


def test_legacy_secrets_in_stored_details_are_removed_at_every_level(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    seed.insert_audit([record(1, details={
        "password": "hunter2",
        "reason": "ok",
        "API_KEY": "soclite_deadbeef_SECRETVALUE",
        "nested": {"token": "t0ken", "fine": 1, "deeper": {"authorization": "Bearer x", "n": 2}},
        "items": [{"secret": "s", "kept": "yes"}],
        "long": "x" * 5000,
    })])  # fmt: skip
    response = get(db_client, team, request_id="req-1")
    text = response.text
    for leaked in ("hunter2", "SECRETVALUE", "t0ken", "Bearer", '"secret"', "soclite_"):
        assert leaked not in text, leaked
    details = response.json()["items"][0]["details"]
    assert details["reason"] == "ok"
    assert details["nested"]["fine"] == 1
    assert details["items"] == [{"kept": "yes"}]
    assert len(details["long"]) == 200
    assert "password" not in details
    assert "API_KEY" not in details


def test_only_allow_listed_fields_leave_the_server(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    seed.insert_audit([record(1, key_hash="abc", internal_note="x", password_hash="y")])
    item = get(db_client, team, request_id="req-1").json()["items"][0]
    assert set(item) == ALLOWED_FIELDS
    assert "abc" not in str(item)
    assert "internal_note" not in str(item)


def test_unusual_stored_records_still_render(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    seed.insert_audit([
        record(1, action="old.renamed.action", details=None),  # missing/invalid details
        record(2, details="not a mapping", target_type=None, ip=None, request_id=None),
    ])  # fmt: skip
    window = {"from": BASE.isoformat(), "to": (BASE + timedelta(hours=1)).isoformat()}
    items = get(db_client, team, **window).json()["items"]
    assert [i["details"] for i in items] == [{}, {}]
    assert get(db_client, team, action="old.renamed.action").json()["items"]


# --- audit.read: recorded once per query, never recursive -------------------------------------


def reads(seed: Seeder) -> list[dict[str, Any]]:
    return seed.audit(action="audit.read")


def test_a_new_query_is_recorded_once_with_only_sanitized_metadata(
    db_client: TestClient, team: Team, seed: Seeder, seeded: None
) -> None:
    response = db_client.get(
        URL,
        params={"action": "user.update", "outcome": "success", "limit": 5},
        headers={**team.tokens["admin"], "X-Request-ID": "trace-123"},
    )
    assert response.status_code == 200
    [read] = reads(seed)
    assert read["actor_id"] == team.ids["admin"]
    assert read["actor_role"] == "admin"
    assert read["request_id"] == "trace-123"
    assert read["outcome"] == "success"
    assert read["target_type"] == "audit_log"
    assert isinstance(read["ts"], datetime)
    assert read["details"] == {
        "filters": {"action": "user.update", "outcome": "success"},
        "returned": 5,
    }


def test_following_pages_of_the_same_query_are_not_recorded_again(
    db_client: TestClient, team: Team, seed: Seeder, seeded: None
) -> None:
    items = all_pages(db_client, team, limit=10, action="user.update")  # 6 pages
    assert len(items) == 60
    assert len(reads(seed)) == 1


def test_reads_never_return_themselves_and_grow_linearly(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    baseline = len(seed.audit())  # the fixture's own logins
    first = get(db_client, team).json()["items"]
    assert len(first) == baseline  # the read is recorded after it completes: not in its result
    assert not [i for i in first if i["action"] == "audit.read"]
    for count in range(2, 6):
        items = get(db_client, team, action="audit.read").json()["items"]
        assert len(items) == count - 1  # only the reads that came before this one
        assert len(reads(seed)) == count  # exactly one new record per query: no cascade
    assert len(seed.audit()) == baseline + 5  # nothing but those five reads was written


def test_refused_and_invalid_reads_record_no_read(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    assert db_client.get(URL, headers=team.tokens["viewer"]).status_code == 403
    assert get(db_client, team, limit=0).status_code == 422
    assert get(db_client, team, cursor="garbage").status_code == 422
    assert reads(seed) == []


def test_an_audit_store_failure_while_recording_does_not_block_the_read(
    db_client: TestClient, team: Team, seeded: None
) -> None:
    with patch.object(AuditRepository, "insert", side_effect=PyMongoError("down")):
        response = get(db_client, team, limit=3)
    assert response.status_code == 200
    assert len(response.json()["items"]) == 3
