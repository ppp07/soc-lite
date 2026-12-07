"""Every alert/incident/assignee operation in the OpenAPI document is checked per role.

Discovered from the live spec, so a new endpoint cannot ship without being covered: all
state-changing operations must refuse a viewer (403) and let reads through for a viewer.
"""

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team

pytestmark = pytest.mark.mongo

OID = "507f1f77bcf86cd799439011"
PREFIXES = ("/api/v1/alerts", "/api/v1/incidents", "/api/v1/users/assignable")
# Alert/incident reads that exist before this milestone remain viewer-readable.
WRITES = {"post", "put", "patch", "delete"}
# Operations that are admin only by design (ADR-0018): an analyst is refused, an admin is not.
ADMIN_ONLY = {("post", "/api/v1/incidents/correlate")}


def operations(client: TestClient) -> list[tuple[str, str]]:
    spec = client.get("/openapi.json").json()
    ops = [
        (method, path)
        for path, item in spec["paths"].items()
        if path.startswith(PREFIXES)
        for method in item
        if method in WRITES | {"get"}
    ]
    assert len(ops) >= 19, ops
    return sorted(ops)


def concrete(path: str) -> str:
    return path.replace("{alert_id}", OID).replace("{incident_id}", OID)


def test_viewer_is_refused_on_every_write_and_allowed_on_every_read(
    db_client: TestClient, team: Team
) -> None:
    wrong = []
    for method, path in operations(db_client):
        status = db_client.request(
            method.upper(), concrete(path), json={} if method in WRITES else None,
            headers=team.tokens["viewer"],
        ).status_code  # fmt: skip
        if method in WRITES and status != 403:
            wrong.append((method, path, status))
        if method == "get" and status in (401, 403) and "assignable" not in path:
            wrong.append((method, path, status))
    assert wrong == []


def test_assignable_directory_is_closed_to_viewers_only(db_client: TestClient, team: Team) -> None:
    url = "/api/v1/users/assignable"
    assert db_client.get(url, headers=team.tokens["viewer"]).status_code == 403
    assert db_client.get(url, headers=team.tokens["analyst"]).status_code == 200
    assert db_client.get(url, headers=team.tokens["admin"]).status_code == 200


def test_analyst_and_admin_are_not_blocked_by_role_on_any_write(
    db_client: TestClient, team: Team
) -> None:
    for who in ("analyst", "admin"):
        for method, path in operations(db_client):
            if method not in WRITES:
                continue
            status = db_client.request(
                method.upper(), concrete(path), json={}, headers=team.tokens[who]
            ).status_code
            if who == "analyst" and (method, path) in ADMIN_ONLY:
                assert status == 403, (who, method, path)
                continue
            assert status != 403, (who, method, path)  # 404/422 are fine: role passed
