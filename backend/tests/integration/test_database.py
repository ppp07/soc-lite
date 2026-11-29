import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from pymongo import MongoClient

from app.core.config import Settings
from app.db.indexes import AUDIT_LOGS, EVENTS, USERS, ensure_indexes, index_definitions
from app.main import create_app

pytestmark = pytest.mark.mongo


def test_ready_reports_mongodb_ok(db_client: TestClient) -> None:
    response = db_client.get("/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "checks": {"mongodb": "ok"}}


def test_liveness_unaffected(db_client: TestClient) -> None:
    assert db_client.get("/health").status_code == 200


def test_indexes_created_at_startup(db_client: TestClient, mongo_uri: str, db_name: str) -> None:
    _ = db_client
    with MongoClient[dict[str, object]](mongo_uri) as sync_client:
        db = sync_client[db_name]
        users = db[USERS].index_information()
        assert users["email_unique"]["unique"] is True
        assert users["username_unique"]["unique"] is True
        events = db[EVENTS].index_information()
        assert {"ts_id", "sev_ts", "cat_ts", "dedupe", "ttl_ingested_at"} <= set(events)
        assert events["ttl_ingested_at"]["expireAfterSeconds"] == 30 * 86400
        assert "actor_ts" in db[AUDIT_LOGS].index_information()


@pytest.mark.anyio
async def test_ensure_indexes_is_idempotent(db_settings: Settings) -> None:
    from app.db.client import create_client

    client = create_client(db_settings)
    try:
        database = client[db_settings.mongodb_db]
        await ensure_indexes(database, db_settings)
        await ensure_indexes(database, db_settings)
    finally:
        await client.close()


def test_retention_zero_disables_ttl_index(db_settings: Settings) -> None:
    disabled = db_settings.model_copy(update={"event_retention_days": 0})
    names = {m.document["name"] for m in index_definitions(disabled)[EVENTS]}
    assert "ttl_ingested_at" not in names


def test_ready_503_when_mongodb_unreachable(db_settings: Settings) -> None:
    # Reserved port on loopback: nothing listens there. Short timeout keeps the test fast.
    broken = db_settings.model_copy(
        update={
            "mongodb_uri": SecretStr("mongodb://127.0.0.1:1"),
            "mongodb_timeout_ms": 200,
        }
    )
    app: FastAPI = create_app(broken)
    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/ready")
        assert response.status_code == 503
        assert response.json() == {"status": "not_ready", "checks": {"mongodb": "failed"}}
        assert client.get("/health").status_code == 200  # liveness stays independent


def test_no_database_configured_is_reported_by_dependency(client: TestClient) -> None:
    # Default test settings have no URI: /ready has no checks, API still starts.
    assert client.get("/ready").json() == {"status": "ready", "checks": {}}
