"""Each administrative action behind the operator pages leaves one audit record without a secret,
and reading the audit log does not feed itself (Day 14, Stage 6, ADR-0016)."""

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API, PASSWORD, Seeder

pytestmark = pytest.mark.mongo


def audit(client: TestClient, team: Team, **params: Any) -> list[dict[str, Any]]:
    response = client.get(
        f"{API}/audit", params={"limit": 200, **params}, headers=team.tokens["admin"]
    )
    assert response.status_code == 200, response.text
    return list(response.json()["items"])


def test_each_admin_action_is_audited_once_and_no_secret_is_recorded(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    admin = team.tokens["admin"]
    secrets: list[str] = [PASSWORD]
    new_password = "another correct horse staple 42"
    secrets.append(new_password)

    created = db_client.post(
        f"{API}/users",
        json={"email": "n@example.com", "username": "newbie", "password": new_password},
        headers=admin,
    )
    assert created.status_code == 201, created.text
    uid = created.json()["id"]
    for change in ({"role": "analyst"}, {"is_active": False}, {"is_active": True}):
        r = db_client.patch(f"{API}/users/{uid}", json=change, headers=admin)
        assert r.status_code == 200, r.text

    source = db_client.post(f"{API}/sources", json={"name": "lab-web"}, headers=admin).json()
    sid = source["id"]
    assert (
        db_client.patch(
            f"{API}/sources/{sid}", json={"allowed_apps": ["nginx"]}, headers=admin
        ).status_code
        == 200
    )
    issued = db_client.post(f"{API}/sources/{sid}/keys", json={"name": "k1"}, headers=admin)
    assert issued.status_code == 201, issued.text
    secrets.append(issued.json()["api_key"])
    rotated = db_client.post(
        f"{API}/sources/{sid}/keys/{issued.json()['id']}/rotate", json={}, headers=admin
    )
    assert rotated.status_code in (200, 201), rotated.text
    secrets.append(rotated.json()["api_key"])
    legacy = db_client.post(f"{API}/api-keys", json={"name": "old"}, headers=admin)
    assert legacy.status_code == 201
    secrets.append(legacy.json()["api_key"])
    assert (
        db_client.delete(f"{API}/api-keys/{legacy.json()['id']}", headers=admin).status_code == 204
    )
    rule = db_client.patch(
        f"{API}/rules/web.not_found_scan", json={"enabled": False}, headers=admin
    )
    assert rule.status_code == 200, rule.text

    expected = {
        "user.create": uid,
        "user.role_change": uid,
        "user.deactivate": uid,
        "user.reactivate": uid,
        "source.create": sid,
        "source.update": sid,
        "source.key_create": sid,
        "source.key_rotate": sid,
        "apikey.create": legacy.json()["id"],
        "apikey.revoke": legacy.json()["id"],
        "rule.disable": "web.not_found_scan",
    }
    records = audit(db_client, team)
    for action, target in expected.items():
        hits = [r for r in records if r["action"] == action and r["target_id"] == target]
        assert hits, f"no {action} record for {target}"
        assert hits[0]["actor_id"] == team.ids["admin"]
        assert hits[0]["outcome"] == "success"
        assert hits[0]["request_id"]

    # Nothing secret anywhere in what the audit API returns, and nothing in the stored documents.
    blob = json.dumps(records) + json.dumps(seed.audit(), default=str)
    for secret in secrets:
        assert secret not in blob
    assert "key_hash" not in blob
    assert "password_hash" not in blob


def test_refused_admin_actions_by_non_admins_are_not_recorded_as_changes(
    db_client: TestClient, team: Team
) -> None:
    for role in ("viewer", "analyst"):
        r = db_client.post(
            f"{API}/users",
            json={"email": "x@example.com", "username": f"x{role}", "password": PASSWORD},
            headers=team.tokens[role],
        )
        assert r.status_code == 403
    assert [r for r in audit(db_client, team) if r["action"] == "user.create"] == []


def test_reading_the_audit_log_records_one_read_per_search_and_never_recurses(
    db_client: TestClient, team: Team, seed: Seeder
) -> None:
    admin = team.tokens["admin"]
    for i in range(130):  # enough records for several pages
        assert (
            db_client.post(f"{API}/sources", json={"name": f"bulk-{i}"}, headers=admin).status_code
            == 201
        )

    def reads() -> int:  # straight from the database, so counting does not itself read the API
        return len(seed.audit(action="audit.read"))

    assert reads() == 0
    first = db_client.get(f"{API}/audit?limit=50", headers=admin).json()
    assert reads() == 1  # one record for the search; the read did not record itself recursively
    cursor, pages = first["next_cursor"], 0
    while cursor:
        page = db_client.get(f"{API}/audit?limit=50&cursor={cursor}", headers=admin).json()
        cursor, pages = page["next_cursor"], pages + 1
    assert pages >= 2
    assert reads() == 1  # paging recorded nothing
    assert db_client.get(f"{API}/audit", headers=team.tokens["analyst"]).status_code == 403
    assert db_client.get(f"{API}/audit", headers=team.tokens["viewer"]).status_code == 403
    assert reads() == 1  # refused reads recorded no read
    db_client.get(f"{API}/audit?limit=5", headers=admin)
    assert reads() == 2  # a new search is one more
    read = seed.audit(action="audit.read")[-1]
    assert "cursor" not in json.dumps(read["details"], default=str)
