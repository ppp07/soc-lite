"""Behavioural route scan: every operation in the OpenAPI document must refuse anonymous
callers unless it is explicitly allow-listed as public. New routes are covered automatically."""

import pytest
from fastapi.testclient import TestClient

pytestmark = pytest.mark.mongo

PUBLIC = {
    ("get", "/health"),
    ("get", "/ready"),
    ("get", "/api/v1/health"),
    ("post", "/api/v1/auth/login"),  # how credentials are obtained; rate-limited
    # Cookie-authenticated rather than bearer-authenticated: CSRF-gated (403 without the
    # header/Origin), rate-limited, and anonymous calls yield 401/204 with no data
    # (see test_refresh_tokens.py).
    ("post", "/api/v1/auth/refresh"),
    ("post", "/api/v1/auth/logout"),
}
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


def test_every_non_public_operation_rejects_anonymous_requests(db_client: TestClient) -> None:
    spec = db_client.get("/openapi.json").json()
    operations = {
        (method, path)
        for path, item in spec["paths"].items()
        for method in item
        if method in HTTP_METHODS
    }
    assert operations >= PUBLIC, "stale entry in the public allow-list"
    assert len(operations) > len(PUBLIC), "scan found no protected routes"
    failures = []
    for method, path in sorted(operations - PUBLIC):
        url = (
            path.replace("{user_id}", "507f1f77bcf86cd799439011")
            .replace("{event_id}", "507f1f77bcf86cd799439011")
            .replace("{key_id}", "507f1f77bcf86cd799439011")
            .replace("{alert_id}", "507f1f77bcf86cd799439011")
            .replace("{incident_id}", "507f1f77bcf86cd799439011")
            .replace("{key}", "auth.brute_force")
        )
        status = db_client.request(method.upper(), url, json={}).status_code
        if status != 401:
            failures.append((method, path, status))
    assert failures == []
