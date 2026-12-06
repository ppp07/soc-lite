"""Shared helpers for integration tests that talk to the API with real users."""

from datetime import UTC, datetime
from typing import Any

from fastapi.testclient import TestClient
from pymongo import MongoClient

from app.core.security import hash_password

PASSWORD = "correct horse battery staple"
API = "/api/v1"


class Seeder:
    """Inserts users directly (the API intentionally has no public registration)."""

    def __init__(self, uri: str, db_name: str) -> None:
        self._uri, self._db = uri, db_name

    def user(self, username: str, role: str = "viewer", *, active: bool = True) -> str:
        with MongoClient[dict[str, Any]](self._uri) as client:
            result = client[self._db].users.insert_one(
                {
                    "email": f"{username}@example.com",
                    "username": username,
                    "password_hash": hash_password(PASSWORD),
                    "role": role,
                    "is_active": active,
                    "failed_login_count": 0,
                    "locked_until": None,
                    "created_at": datetime.now(UTC),
                    "last_login_at": None,
                }
            )
            return str(result.inserted_id)

    def audit(self, **query: Any) -> list[dict[str, Any]]:
        with MongoClient[dict[str, Any]](self._uri) as client:
            return list(client[self._db].audit_logs.find(query))

    def insert_audit(self, records: list[dict[str, Any]]) -> None:
        """Insert audit records exactly as given (explicit ``ts``): legacy, odd or bulk data."""
        with MongoClient[dict[str, Any]](self._uri) as client:
            client[self._db].audit_logs.insert_many(records)

    def raw_alert(self, alert_id: str) -> dict[str, Any]:
        from bson import ObjectId

        with MongoClient[dict[str, Any]](self._uri) as client:
            doc = client[self._db].alerts.find_one({"_id": ObjectId(alert_id)})
            assert doc is not None
            return doc

    def link_count(self, incident_id: str) -> int:
        from bson import ObjectId

        with MongoClient[dict[str, Any]](self._uri) as client:
            return client[self._db].incident_alerts.count_documents(
                {"incident_id": ObjectId(incident_id)}
            )

    def add_links(self, incident_id: str, count: int) -> None:
        """Insert raw links (to alerts that do not exist) to emulate a huge legacy incident."""
        from bson import ObjectId

        with MongoClient[dict[str, Any]](self._uri) as client:
            client[self._db].incident_alerts.insert_many(
                [
                    {
                        "incident_id": ObjectId(incident_id),
                        "incident_reference": "INC-LEGACY",
                        "alert_id": ObjectId(),
                        "linked_by": "seed",
                        "linked_at": datetime.now(UTC),
                    }
                    for _ in range(count)
                ]
            )

    def deactivate(self, username: str) -> None:
        with MongoClient[dict[str, Any]](self._uri) as client:
            client[self._db].users.update_one(
                {"username": username}, {"$set": {"is_active": False}}
            )

    def user_doc(self, username: str) -> dict[str, Any]:
        with MongoClient[dict[str, Any]](self._uri) as client:
            doc = client[self._db].users.find_one({"username": username})
            assert doc is not None
            return doc


def login(client: TestClient, username: str, password: str = PASSWORD) -> Any:
    return client.post(f"{API}/auth/login", json={"username": username, "password": password})


def bearer(client: TestClient, username: str) -> dict[str, str]:
    response = login(client, username)
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def create_api_key(client: TestClient, admin: dict[str, str], name: str = "collector") -> str:
    response = client.post(f"{API}/api-keys", json={"name": name}, headers=admin)
    assert response.status_code == 201, response.text
    return str(response.json()["api_key"])


def make_event(**overrides: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "timestamp": "2026-11-01T10:00:00Z",
        "category": "authentication",
        "action": "ssh_login",
        "outcome": "failure",
        "severity": "medium",
        "description": "Failed SSH login for invalid user",
        "source_ip": "203.0.113.10",
        "destination_ip": "198.51.100.5",
        "source_app": "sshd",
        "metadata": {"user": "root", "port": 22},
    }
    event.update(overrides)
    return event


def ingest(client: TestClient, key: str, events: list[dict[str, Any]]) -> Any:
    return client.post(f"{API}/ingest/events", json={"events": events}, headers={"X-API-Key": key})
