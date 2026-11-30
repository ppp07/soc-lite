"""Fixtures for tests that need a real MongoDB (ADR-0005: no database mocks).

Set ``TEST_MONGODB_URI`` to a throwaway server, e.g. the loopback-only container started by
``scripts/test-mongo.sh``. Every test gets its own uniquely named database, dropped afterwards.
Tests marked ``mongo`` are skipped when the variable is unset, so the suite still runs without
Docker.
"""

import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from pymongo import MongoClient

from app.core.config import Environment, Settings
from app.main import create_app
from tests.integration.helpers import API, Seeder, bearer, create_api_key, ingest, make_event

# Read at import time: the autouse ``_clean_env`` fixture strips SOC_* variables per test.
TEST_MONGODB_URI = os.environ.get("TEST_MONGODB_URI")


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if TEST_MONGODB_URI:
        return
    if os.environ.get("CI"):
        # In CI the Mongo-backed tests must run; silently skipping them would hide failures.
        raise pytest.UsageError("TEST_MONGODB_URI must be set in CI")
    skip = pytest.mark.skip(reason="TEST_MONGODB_URI is not set")
    for item in items:
        if "mongo" in item.keywords:
            item.add_marker(skip)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def mongo_uri() -> str:
    assert TEST_MONGODB_URI
    return TEST_MONGODB_URI


@pytest.fixture
def db_name(mongo_uri: str) -> Iterator[str]:
    name = f"soclite_test_{uuid.uuid4().hex[:12]}"
    yield name
    with MongoClient[dict[str, object]](mongo_uri, serverSelectionTimeoutMS=3000) as sync_client:
        sync_client.drop_database(name)


@pytest.fixture
def db_settings(mongo_uri: str, db_name: str) -> Settings:
    return Settings(
        _env_file=None,
        environment=Environment.TEST,
        log_json=True,
        cors_allowed_origins=["http://localhost:5173"],
        mongodb_uri=SecretStr(mongo_uri),
        mongodb_db=db_name,
        jwt_secret=SecretStr("test-only-signing-key-" + "k" * 32),
    )


@pytest.fixture
def db_app(db_settings: Settings) -> FastAPI:
    return create_app(db_settings)


@pytest.fixture
def db_client(db_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(db_app, raise_server_exceptions=False) as test_client:
        yield test_client


@pytest.fixture
def seed(mongo_uri: str, db_name: str, db_client: TestClient) -> Seeder:
    _ = db_client  # app started => indexes exist
    return Seeder(mongo_uri, db_name)


@dataclass(frozen=True)
class Team:
    """One user per role (plus a second analyst), logged in."""

    tokens: dict[str, dict[str, str]]
    ids: dict[str, str]


@pytest.fixture
def team(seed: Seeder, db_client: TestClient) -> Team:
    users = {
        "viewer": ("vera", "viewer"),
        "analyst": ("ann", "analyst"),
        "analyst2": ("bob", "analyst"),
        "admin": ("root", "admin"),
    }
    ids = {key: seed.user(name, role) for key, (name, role) in users.items()}
    tokens = {key: bearer(db_client, name) for key, (name, _role) in users.items()}
    return Team(tokens=tokens, ids=ids)


@pytest.fixture
def alert_ids(db_client: TestClient, team: Team) -> list[str]:
    """Real alerts produced by the real engine from ingested events (two attacker IPs)."""
    key = create_api_key(db_client, team.tokens["admin"])

    def burst(ip: str, n: int) -> list[dict[str, Any]]:
        now = datetime.now(UTC)
        return [
            make_event(
                timestamp=(now - timedelta(seconds=120 - i * 0.5)).isoformat(),
                source_ip=ip,
                metadata={"username": "root"},
                fingerprint=f"{ip}-{i}",
            )
            for i in range(n)
        ]

    assert ingest(db_client, key, burst("203.0.113.9", 25)).status_code == 201
    assert ingest(db_client, key, burst("198.51.100.77", 25)).status_code == 201
    run = db_client.post(f"{API}/detection/run", headers=team.tokens["admin"])
    assert run.status_code == 200, run.text
    page = db_client.get(f"{API}/alerts", headers=team.tokens["viewer"]).json()
    ids = [a["id"] for a in page["items"]]
    assert len(ids) >= 2, page
    return ids
