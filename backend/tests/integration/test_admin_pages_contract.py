"""What the Sources and Administration pages rely on (Day 14, Stage 4)."""

import json

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API
from tests.integration.test_sources import create_source, issue_key

pytestmark = pytest.mark.mongo


def test_the_key_list_tells_attached_keys_from_unattached_ones(
    db_client: TestClient, team: Team
) -> None:
    admin = team.tokens["admin"]
    source = create_source(db_client, team)
    bound = issue_key(db_client, team, source["id"])
    loose = db_client.post(f"{API}/api-keys", json={"name": "legacy"}, headers=admin).json()
    items = {k["id"]: k for k in db_client.get(f"{API}/api-keys", headers=admin).json()["items"]}
    assert items[bound["id"]]["source_id"] == source["id"]
    assert items[loose["id"]]["source_id"] is None


def test_no_listing_ever_carries_a_key_value_hash_or_password(
    db_client: TestClient, team: Team
) -> None:
    source = create_source(db_client, team)
    secret = issue_key(db_client, team, source["id"])["api_key"]
    for role, path in [
        ("admin", "/api-keys"),
        ("admin", "/users"),
        ("admin", "/sources"),
        ("analyst", "/sources"),
        ("analyst", f"/sources/{source['id']}"),
        ("admin", f"/sources/{source['id']}"),
    ]:
        text = db_client.get(f"{API}{path}", headers=team.tokens[role]).text
        assert secret not in text, path
        for forbidden in ("key_hash", "password", "api_key"):
            assert forbidden not in repr(json.loads(text)), (path, forbidden)


def test_the_user_list_is_for_administrators_only(db_client: TestClient, team: Team) -> None:
    assert db_client.get(f"{API}/users", headers=team.tokens["admin"]).status_code == 200
    for role in ("viewer", "analyst"):
        assert db_client.get(f"{API}/users", headers=team.tokens[role]).status_code == 403
        assert db_client.get(f"{API}/api-keys", headers=team.tokens[role]).status_code == 403
    assert db_client.get(f"{API}/users").status_code == 401
