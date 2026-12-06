"""PATCH /rules/{key}: what the Rules page relies on (Day 14, Stage 3).

Every effective change leaves exactly the audit record the page promises, a no-op leaves none, a
refused change leaves none and changes nothing, and ``updated_at`` is a timestamp a strict ISO
parser accepts (the frontend's schema rejects a naive one).
"""

from datetime import datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API

pytestmark = pytest.mark.mongo

KEY = "web.not_found_scan"
URL = f"{API}/rules/{KEY}"


def rule_audit(client: TestClient, team: Team) -> list[dict[str, Any]]:
    items = client.get(
        f"{API}/audit?limit=200&target_type=detection_rule", headers=team.tokens["admin"]
    )
    assert items.status_code == 200, items.text
    return [r for r in items.json()["items"] if r["target_id"] == KEY]


def test_a_change_records_exactly_one_entry_per_effect(db_client: TestClient, team: Team) -> None:
    admin = team.tokens["admin"]
    before = db_client.get(URL, headers=admin).json()
    both = {"enabled": not before["enabled"], "params": {"min_distinct_paths": 25}}
    assert db_client.patch(URL, json=both, headers=admin).status_code == 200
    actions = sorted(r["action"] for r in rule_audit(db_client, team))
    assert actions == sorted(
        ["rule.params_update", "rule.disable" if before["enabled"] else "rule.enable"]
    )
    entry = next(r for r in rule_audit(db_client, team) if r["action"] == "rule.params_update")
    assert entry["actor_role"] == "admin"
    assert entry["details"]["params"]["min_distinct_paths"] == 25


def test_a_request_that_changes_nothing_records_nothing(db_client: TestClient, team: Team) -> None:
    admin = team.tokens["admin"]
    current = db_client.get(URL, headers=admin).json()
    same = {"enabled": current["enabled"], "params": current["params"]}
    assert db_client.patch(URL, json=same, headers=admin).status_code == 200
    assert rule_audit(db_client, team) == []


def test_a_refused_change_changes_and_records_nothing(db_client: TestClient, team: Team) -> None:
    admin = team.tokens["admin"]
    before = db_client.get(URL, headers=admin).json()
    bad = db_client.patch(URL, json={"params": {"min_distinct_paths": 0}}, headers=admin)
    assert bad.status_code == 422
    after = db_client.get(URL, headers=admin).json()
    assert after["params"] == before["params"]
    assert after["enabled"] == before["enabled"]
    assert rule_audit(db_client, team) == []


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_only_an_admin_can_change_a_rule(db_client: TestClient, team: Team, role: str) -> None:
    resp = db_client.patch(URL, json={"enabled": False}, headers=team.tokens[role])
    assert resp.status_code == 403
    assert rule_audit(db_client, team) == []


def test_updated_at_is_an_offset_aware_timestamp_after_a_change(
    db_client: TestClient, team: Team
) -> None:
    admin = team.tokens["admin"]
    changed = db_client.patch(
        URL, json={"params": {"min_distinct_paths": 12}}, headers=admin
    ).json()
    for stamp in (changed["updated_at"], db_client.get(URL, headers=admin).json()["updated_at"]):
        assert datetime.fromisoformat(stamp).utcoffset() is not None, stamp
        assert stamp.endswith("Z"), stamp
