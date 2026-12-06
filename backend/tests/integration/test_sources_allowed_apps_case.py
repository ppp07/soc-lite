"""Regression: ``allowed_apps`` is normalised to the event ``source_app`` pattern (Day 14).

Before, a source could be saved with ``["Nginx"]``; events are lower-cased on ingest, so that
source rejected every event it received.
"""

from typing import Any

import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient

from tests.integration.conftest import Team
from tests.integration.helpers import API, ingest, make_event
from tests.integration.test_sources import create_source, get_source, issue_key

pytestmark = pytest.mark.mongo


def test_a_capitalised_entry_is_stored_lower_case_and_matches_events(
    db_client: TestClient, team: Team
) -> None:
    src = create_source(db_client, team, "web-1", allowed_apps=["Nginx", " NGINX ", "sshd"])
    assert src["allowed_apps"] == ["nginx", "sshd"]  # normalised and de-duplicated, order kept
    key = issue_key(db_client, team, src["id"])["api_key"]
    assert ingest(db_client, key, [make_event(source_app="nginx")]).status_code == 201
    other = ingest(db_client, key, [make_event(fingerprint="x", source_app="apache")])
    assert other.status_code == 422  # the allow-list still restricts


def test_an_edit_is_normalised_too(db_client: TestClient, team: Team) -> None:
    src = create_source(db_client, team, "web-2", allowed_apps=["sshd"])
    url = f"{API}/sources/{src['id']}"
    response = db_client.patch(url, json={"allowed_apps": ["NGINX"]}, headers=team.tokens["admin"])
    assert response.status_code == 200
    assert get_source(db_client, team, src["id"])["allowed_apps"] == ["nginx"]


@pytest.mark.parametrize("bad", ["", "-x", ".x", "_x", "a b", "a/b", "x" * 65, "ng\nnx", "é"])
def test_values_no_event_could_match_are_rejected(
    db_client: TestClient, team: Team, bad: str
) -> None:
    response = db_client.post(
        f"{API}/sources",
        json={"name": "bad-one", "allowed_apps": [bad]},
        headers=team.tokens["admin"],
    )
    assert response.status_code == 422


def test_a_source_saved_before_the_fix_with_upper_case_now_works(
    db_client: TestClient, team: Team, mongo_uri: str, db_name: str
) -> None:
    src = create_source(db_client, team, "legacy", allowed_apps=["nginx"])
    with MongoClient[dict[str, Any]](mongo_uri) as client:  # emulate the old, unnormalised data
        client[db_name].sources.update_one(
            {"name": "legacy"}, {"$set": {"allowed_apps": ["Nginx"]}}
        )
    key = issue_key(db_client, team, src["id"])["api_key"]
    assert ingest(db_client, key, [make_event(source_app="nginx")]).status_code == 201
