"""Minimum role for every operation behind the Day 14 operator pages, checked per role.

The expected table below is the contract (ADR-0016 section 5). The test discovers operations from
the live OpenAPI document and fails when one is missing from the table, so a new route under these
prefixes cannot ship without someone deciding its role.
"""

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team

pytestmark = pytest.mark.mongo

OID = "507f1f77bcf86cd799439011"
PREFIXES = (
    "/api/v1/audit",
    "/api/v1/events",
    "/api/v1/rules",
    "/api/v1/sources",
    "/api/v1/users",
    "/api/v1/api-keys",
)
EXPECTED = {
    ("get", "/api/v1/audit"): "admin",
    ("get", "/api/v1/events"): "viewer",
    ("get", "/api/v1/events/{event_id}"): "viewer",
    ("get", "/api/v1/rules"): "viewer",
    ("get", "/api/v1/rules/{key}"): "viewer",
    ("patch", "/api/v1/rules/{key}"): "admin",
    ("get", "/api/v1/sources"): "analyst",
    ("post", "/api/v1/sources"): "admin",
    ("get", "/api/v1/sources/{source_id}"): "analyst",
    ("patch", "/api/v1/sources/{source_id}"): "admin",
    ("post", "/api/v1/sources/{source_id}/keys"): "admin",
    ("post", "/api/v1/sources/{source_id}/keys/{key_id}/rotate"): "admin",
    ("get", "/api/v1/users"): "admin",
    ("post", "/api/v1/users"): "admin",
    ("get", "/api/v1/users/assignable"): "analyst",
    ("get", "/api/v1/users/{user_id}"): "admin",
    ("patch", "/api/v1/users/{user_id}"): "admin",
    ("get", "/api/v1/api-keys"): "admin",
    ("post", "/api/v1/api-keys"): "admin",
    ("delete", "/api/v1/api-keys/{key_id}"): "admin",
}
RANK = {"viewer": 1, "analyst": 2, "admin": 3}
WHO = {"viewer": "viewer", "analyst": "analyst", "admin": "admin"}
METHODS = {"get", "post", "put", "patch", "delete"}


def concrete(path: str) -> str:
    return (
        path.replace("{event_id}", OID)
        .replace("{source_id}", OID)
        .replace("{key_id}", OID)
        .replace("{user_id}", OID)
        .replace("{key}", "web.not_found_scan")
    )


def discovered(client: TestClient) -> set[tuple[str, str]]:
    spec = client.get("/openapi.json").json()
    return {
        (method, path)
        for path, item in spec["paths"].items()
        if path.startswith(PREFIXES)
        for method in item
        if method in METHODS
    }


def test_every_operation_behind_the_operator_pages_has_a_declared_role(
    db_client: TestClient,
) -> None:
    assert discovered(db_client) == set(EXPECTED)


def test_each_role_is_refused_below_the_minimum_and_never_refused_at_or_above_it(
    db_client: TestClient, team: Team
) -> None:
    wrong = []
    for (method, path), minimum in sorted(EXPECTED.items()):
        for role in WHO:
            status = db_client.request(
                method.upper(),
                concrete(path),
                json={} if method != "get" else None,
                headers=team.tokens[role],
            ).status_code
            allowed = RANK[role] >= RANK[minimum]
            if allowed and status in (401, 403):
                wrong.append((role, method, path, status, "refused but allowed"))
            if not allowed and status != 403:
                wrong.append((role, method, path, status, "should be 403"))
    assert wrong == []
