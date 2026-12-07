"""Response-shape contracts for the operator pages, taken from the REAL API (Day 14).

The frontend has no schemas for these areas yet (Stage 2 writes them). This test records, from live
responses over a real MongoDB, the exact field names and JSON types each endpoint returns, and
compares them with a committed snapshot and with the OpenAPI document. A backend change that adds,
removes, renames or retypes a field fails here, with the frontend schemas as the thing to update.

Regenerate deliberately with ``UPDATE_CONTRACT_SNAPSHOTS=1`` (see the failure message) and review
the diff of ``tests/contract_shapes/operator_pages.json``. API key values are never written: only
their type.
"""

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API, create_api_key, ingest, make_event

pytestmark = pytest.mark.mongo

SNAPSHOT = Path(__file__).resolve().parents[1] / "contract_shapes" / "operator_pages.json"
# Free-form by design: the keys inside vary per event, rule or record.
OPAQUE = {
    "metadata", "details", "params", "default_params", "params_schema",
    "result", "playbook_snapshot",
}  # fmt: skip
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


def shape(value: Any, key: str = "") -> Any:
    """Field names and JSON types of a response. Values never appear in the result."""
    if key in OPAQUE:
        return "object"
    if isinstance(value, dict):
        return {k: shape(v, k) for k, v in sorted(value.items())}
    if isinstance(value, list):
        merged: dict[str, Any] = {}
        scalars: set[str] = set()
        for item in value:
            s = shape(item, key)
            if isinstance(s, dict):
                for k, v in s.items():
                    merged[k] = v if k not in merged or merged[k] == v else _union(merged[k], v)
            else:
                scalars.add(str(s))
        return [merged] if merged else sorted(scalars) or ["(empty)"]
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "datetime" if ISO.match(value) else "string"
    msg = f"unsupported JSON value {type(value)}"
    raise AssertionError(msg)


def _union(a: Any, b: Any) -> Any:
    left = a.split("|") if isinstance(a, str) else None
    right = b.split("|") if isinstance(b, str) else None
    if left is None or right is None:
        return a  # structural difference between list items: keep the first, tests use stable data
    return "|".join(sorted(set(left) | set(right)))


def collect(client: TestClient, team: Team) -> dict[str, Any]:
    admin, analyst, viewer = (team.tokens[r] for r in ("admin", "analyst", "viewer"))
    key = create_api_key(client, admin, "contract-collector")
    web = make_event(
        timestamp="2026-11-01T10:00:00Z", category="web", action="http_request", outcome="failure",
        severity="low", description="GET /admin 404", source_app="nginx", fingerprint="c-1",
        metadata={"method": "GET", "path": "/admin", "status_code": 404, "host": "shop.test"},
        raw='203.0.113.10 - - "GET /admin HTTP/1.1" 404 0',
    )  # fmt: skip
    info = make_event(
        timestamp="2026-11-01T10:01:00Z", category="system", action="startup", outcome="success",
        severity="info", description="agent started", source_app="agent", fingerprint="c-2",
        destination_ip=None, metadata={},
    )  # fmt: skip
    assert ingest(client, key, [web, info]).status_code == 201

    def body(response: Any) -> Any:
        assert response.status_code in (200, 201), response.text
        return response.json()

    page = body(client.get(f"{API}/events", params={"limit": 50}, headers=viewer))
    detail = body(client.get(f"{API}/events/{page['items'][0]['id']}", headers=viewer))
    source = body(
        client.post(
            f"{API}/sources",
            json={"name": "contract-web", "allowed_apps": ["nginx"], "description": "d"},
            headers=admin,
        )
    )
    created_key = body(
        client.post(f"{API}/sources/{source['id']}/keys", json={"name": "k1"}, headers=admin)
    )
    rotated = body(
        client.post(
            f"{API}/sources/{source['id']}/keys/{created_key['id']}/rotate",
            json={"grace_hours": 1},
            headers=admin,
        )
    )
    standalone = body(client.post(f"{API}/api-keys", json={"name": "solo"}, headers=admin))
    audit = body(client.get(f"{API}/audit", params={"limit": 50}, headers=admin))
    assert audit["items"], "the setup itself must have written audit records"
    return {
        "GET /events": page,
        "GET /events/{id}": detail,
        "GET /rules": body(client.get(f"{API}/rules", headers=viewer)),
        "GET /rules/{key}": body(client.get(f"{API}/rules/web.not_found_scan", headers=viewer)),
        "GET /sources": body(client.get(f"{API}/sources", headers=analyst)),
        "GET /sources/{id}": body(client.get(f"{API}/sources/{source['id']}", headers=analyst)),
        "POST /sources": source,
        "POST /sources/{id}/keys": created_key,
        "POST /sources/{id}/keys/{key_id}/rotate": rotated,
        "GET /users": body(client.get(f"{API}/users", headers=admin)),
        "GET /users/assignable": body(client.get(f"{API}/users/assignable", headers=analyst)),
        "GET /api-keys": body(client.get(f"{API}/api-keys", headers=admin)),
        "POST /api-keys": standalone,
        "GET /audit": audit,
    }


def test_responses_match_the_committed_shapes(db_client: TestClient, team: Team) -> None:
    actual = {name: shape(resp) for name, resp in collect(db_client, team).items()}
    if os.environ.get("UPDATE_CONTRACT_SNAPSHOTS") == "1":
        SNAPSHOT.write_text(json.dumps(actual, indent=2, sort_keys=True) + "\n")
    expected = json.loads(SNAPSHOT.read_text())
    drift = {n: (expected.get(n), s) for n, s in actual.items() if expected.get(n) != s}
    assert not drift, (
        "response shape changed: update the frontend schemas, then regenerate with "
        "UPDATE_CONTRACT_SNAPSHOTS=1\n" + json.dumps(drift, indent=2, sort_keys=True)
    )
    assert set(expected) == set(actual)


def test_responses_agree_with_the_openapi_document(db_client: TestClient, team: Team) -> None:
    """Every returned field is declared, and every required field is returned."""
    spec = db_client.get("/openapi.json").json()
    schemas = spec["components"]["schemas"]

    def resolve(node: dict[str, Any]) -> dict[str, Any]:
        if "$ref" in node:
            return dict(schemas[node["$ref"].rsplit("/", 1)[1]])
        for option in node.get("anyOf", []):
            if option.get("type") != "null":
                return resolve(option)
        return node

    def check(value: Any, node: dict[str, Any], where: str) -> None:
        node = resolve(node)
        if isinstance(value, list):
            for item in value:
                check(item, node.get("items", {}), where + "[]")
        elif isinstance(value, dict) and "properties" in node:
            props, required = node["properties"], set(node.get("required", []))
            assert set(value) <= set(props), (where, sorted(set(value) - set(props)))
            assert required <= set(value), (where, sorted(required - set(value)))
            for name, item in value.items():
                if name not in OPAQUE:
                    check(item, props[name], f"{where}.{name}")

    responses = collect(db_client, team)
    rotate = "/api/v1/sources/{source_id}/keys/{key_id}/rotate"
    paths = {
        "GET /events": ("/api/v1/events", "get", "200"),
        "GET /events/{id}": ("/api/v1/events/{event_id}", "get", "200"),
        "GET /rules": ("/api/v1/rules", "get", "200"),
        "GET /rules/{key}": ("/api/v1/rules/{key}", "get", "200"),
        "GET /sources": ("/api/v1/sources", "get", "200"),
        "GET /sources/{id}": ("/api/v1/sources/{source_id}", "get", "200"),
        "POST /sources": ("/api/v1/sources", "post", "201"),
        "POST /sources/{id}/keys": ("/api/v1/sources/{source_id}/keys", "post", "201"),
        "POST /sources/{id}/keys/{key_id}/rotate": (rotate, "post", "201"),
        "GET /users": ("/api/v1/users", "get", "200"),
        "GET /users/assignable": ("/api/v1/users/assignable", "get", "200"),
        "GET /api-keys": ("/api/v1/api-keys", "get", "200"),
        "POST /api-keys": ("/api/v1/api-keys", "post", "201"),
        "GET /audit": ("/api/v1/audit", "get", "200"),
    }
    assert set(paths) == set(responses)
    for name, (path, method, status) in paths.items():
        schema = spec["paths"][path][method]["responses"][status]["content"]["application/json"][
            "schema"
        ]
        check(responses[name], schema, name)


def test_the_snapshot_holds_no_secret_values() -> None:
    text = SNAPSHOT.read_text()
    assert "soclite_" not in text
    assert not re.search(r"[0-9a-f]{24}", text)  # no ids, hence no data at all
    assert "@" not in text  # no e-mail addresses
