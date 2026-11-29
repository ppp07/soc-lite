"""Mixed outcomes inside one bulk insert: report per event instead of failing the batch."""

from typing import Any

import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient

from tests.integration.helpers import API, Seeder, bearer, create_api_key, ingest, make_event

pytestmark = pytest.mark.mongo


def test_storage_failure_of_one_event_is_reported_by_index(
    db_client: TestClient, seed: Seeder, mongo_uri: str, db_name: str
) -> None:
    seed.user("root", "admin")
    key = create_api_key(db_client, bearer(db_client, "root"))
    # Collection-level JSON-schema validator that rejects exactly one event (action 'poison'):
    # a deterministic non-duplicate write error inside an otherwise good batch.
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        client[db_name].command(
            "collMod",
            "events",
            validator={"action": {"$ne": "poison"}},
            validationLevel="strict",
            validationAction="error",
        )
    events = [make_event(action="ok_one"), make_event(action="poison"), make_event(action="ok_two")]
    response = ingest(db_client, key, events)
    assert response.status_code == 207
    body = response.json()
    assert (body["accepted"], body["failed"], body["rejected"]) == (2, 1, 0)
    assert [e["index"] for e in body["errors"]] == [1]
    assert "safe to retry" in body["errors"][0]["errors"][0]["msg"]
    listing = db_client.get(f"{API}/events", headers=bearer(db_client, "root"))
    assert sorted(i["action"] for i in listing.json()["items"]) == ["ok_one", "ok_two"]


def test_nothing_stored_because_of_storage_errors_is_503(
    db_client: TestClient, seed: Seeder, mongo_uri: str, db_name: str
) -> None:
    seed.user("root", "admin")
    key = create_api_key(db_client, bearer(db_client, "root"))
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        client[db_name].command(
            "collMod", "events", validator={"action": {"$ne": "poison"}}, validationAction="error"
        )
    response = ingest(db_client, key, [make_event(action="poison")])
    assert response.status_code == 503
    assert response.json()["failed"] == 1
    assert response.headers["retry-after"] == "5"
