"""Minimum role for EVERY bearer-authenticated operation, observed per role (Day 14, Stage 6).

``test_operator_rbac_matrix.py`` pins the routes behind the five operator pages. This file covers
the whole OpenAPI document, so no route anywhere can ship without a declared minimum role. Auth,
health, the live stream (long-lived) and API-key ingestion are covered by their own tests.
"""

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team

pytestmark = pytest.mark.mongo

OID = "507f1f77bcf86cd799439011"
EXCLUDED = {
    ("get", "/health"),
    ("get", "/ready"),
    ("get", "/api/v1/health"),
    ("post", "/api/v1/auth/login"),
    ("post", "/api/v1/auth/refresh"),
    ("post", "/api/v1/auth/logout"),
    ("get", "/api/v1/stream"),
    ("post", "/api/v1/ingest/events"),
}
RANK = {"viewer": 1, "analyst": 2, "admin": 3}
EXPECTED = {
    ("get", "/api/v1/response/actions"): "viewer",
    ("get", "/api/v1/response/executions"): "viewer",
    ("get", "/api/v1/response/executions/{execution_id}"): "viewer",
    ("get", "/api/v1/response/playbooks"): "viewer",
    ("get", "/api/v1/response/playbooks/{playbook_id}"): "viewer",
    ("patch", "/api/v1/response/playbooks/{playbook_id}"): "admin",
    ("post", "/api/v1/response/executions/{execution_id}/approve"): "admin",
    ("post", "/api/v1/response/executions/{execution_id}/cancel"): "analyst",
    ("post", "/api/v1/response/executions/{execution_id}/reject"): "admin",
    ("post", "/api/v1/response/executions/{execution_id}/run"): "analyst",
    ("post", "/api/v1/response/incidents/{incident_id}/executions"): "analyst",
    ("post", "/api/v1/response/playbooks"): "admin",
    ("delete", "/api/v1/api-keys/{key_id}"): "admin",
    ("delete", "/api/v1/incidents/{incident_id}/alerts/{alert_id}"): "analyst",
    ("get", "/api/v1/alerts"): "viewer",
    ("get", "/api/v1/alerts/{alert_id}"): "viewer",
    ("get", "/api/v1/alerts/{alert_id}/history"): "viewer",
    ("get", "/api/v1/api-keys"): "admin",
    ("get", "/api/v1/audit"): "admin",
    ("get", "/api/v1/auth/me"): "viewer",
    ("get", "/api/v1/dashboard/summary"): "viewer",
    ("get", "/api/v1/dashboard/timeseries"): "viewer",
    ("get", "/api/v1/dashboard/top"): "viewer",
    ("get", "/api/v1/events"): "viewer",
    ("get", "/api/v1/events/{event_id}"): "viewer",
    ("get", "/api/v1/incidents"): "viewer",
    ("get", "/api/v1/incidents/{incident_id}"): "viewer",
    ("get", "/api/v1/incidents/{incident_id}/timeline"): "viewer",
    ("get", "/api/v1/ml/status"): "viewer",
    ("get", "/api/v1/rules"): "viewer",
    ("get", "/api/v1/rules/{key}"): "viewer",
    ("get", "/api/v1/sources"): "analyst",
    ("get", "/api/v1/sources/{source_id}"): "analyst",
    ("get", "/api/v1/users"): "admin",
    ("get", "/api/v1/users/assignable"): "analyst",
    ("get", "/api/v1/users/{user_id}"): "admin",
    ("patch", "/api/v1/incidents/{incident_id}"): "analyst",
    ("patch", "/api/v1/rules/{key}"): "admin",
    ("patch", "/api/v1/sources/{source_id}"): "admin",
    ("patch", "/api/v1/users/{user_id}"): "admin",
    ("post", "/api/v1/alerts/{alert_id}/acknowledge"): "analyst",
    ("post", "/api/v1/alerts/{alert_id}/notes"): "analyst",
    ("post", "/api/v1/alerts/{alert_id}/reopen"): "analyst",
    ("post", "/api/v1/alerts/{alert_id}/status"): "analyst",
    ("post", "/api/v1/api-keys"): "admin",
    ("post", "/api/v1/detection/run"): "admin",
    ("post", "/api/v1/incidents"): "analyst",
    ("post", "/api/v1/incidents/correlate"): "admin",
    ("post", "/api/v1/incidents/{incident_id}/alerts"): "analyst",
    ("post", "/api/v1/incidents/{incident_id}/notes"): "analyst",
    ("post", "/api/v1/incidents/{incident_id}/status"): "analyst",
    ("post", "/api/v1/ml/run"): "admin",
    ("post", "/api/v1/sources"): "admin",
    ("post", "/api/v1/sources/{source_id}/keys"): "admin",
    ("post", "/api/v1/sources/{source_id}/keys/{key_id}/rotate"): "admin",
    ("post", "/api/v1/users"): "admin",
    ("put", "/api/v1/alerts/{alert_id}/assignee"): "analyst",
    ("put", "/api/v1/alerts/{alert_id}/ml-feedback"): "analyst",
    ("put", "/api/v1/incidents/{incident_id}/assignee"): "analyst",
}


def concrete(path: str) -> str:
    out = path
    for name in (
        "event_id",
        "source_id",
        "key_id",
        "user_id",
        "alert_id",
        "incident_id",
        "execution_id",
        "playbook_id",
    ):
        out = out.replace("{" + name + "}", OID)
    return out.replace("{key}", "web.not_found_scan")


def operations(client: TestClient) -> set[tuple[str, str]]:
    spec = client.get("/openapi.json").json()
    return {
        (method, path)
        for path, item in spec["paths"].items()
        for method in item
        if method in {"get", "post", "put", "patch", "delete"}
    } - EXCLUDED


def test_every_operation_has_a_declared_minimum_role(db_client: TestClient) -> None:
    assert operations(db_client) == set(EXPECTED)


def test_every_operation_refuses_below_and_admits_at_or_above_its_minimum(
    db_client: TestClient, team: Team
) -> None:
    wrong = []
    for (method, path), minimum in sorted(EXPECTED.items()):
        for role in RANK:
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
