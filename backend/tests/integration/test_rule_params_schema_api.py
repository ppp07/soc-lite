"""``params_schema`` over the real API: published limits match what PATCH accepts and refuses."""

from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API

pytestmark = pytest.mark.mongo

KEY = "web.not_found_scan"


def test_listing_and_detail_carry_the_schema_for_every_role(
    db_client: TestClient, team: Team
) -> None:
    for role in ("viewer", "analyst", "admin"):
        listing = db_client.get(f"{API}/rules", headers=team.tokens[role]).json()["items"]
        assert all(r["params_schema"]["type"] == "object" for r in listing), role
        one = db_client.get(f"{API}/rules/{KEY}", headers=team.tokens[role]).json()
        assert "min_distinct_paths" in one["params_schema"]["properties"]


def test_the_published_bounds_are_the_bounds_patch_enforces(
    db_client: TestClient, team: Team
) -> None:
    url, admin = f"{API}/rules/{KEY}", team.tokens["admin"]
    spec = db_client.get(url, headers=admin).json()["params_schema"]["properties"][
        "min_distinct_paths"
    ]
    lo, hi = spec["minimum"], spec["maximum"]

    def patch(value: Any) -> int:
        body = {"params": {"min_distinct_paths": value}}
        return db_client.patch(url, json=body, headers=admin).status_code

    assert patch(lo) == 200
    assert patch(hi) == 200
    for illegal in (lo - 1, hi + 1, 0, -5, "ten", None, 3.5):
        assert patch(illegal) == 422, illegal
    # The last refusal left the rule as the last success set it.
    assert db_client.get(url, headers=admin).json()["params"]["min_distinct_paths"] == hi


def test_an_unknown_parameter_is_refused_even_though_the_schema_is_only_advice(
    db_client: TestClient, team: Team
) -> None:
    url, admin = f"{API}/rules/{KEY}", team.tokens["admin"]
    before = db_client.get(url, headers=admin).json()
    response = db_client.patch(url, json={"params": {"not_in_schema": 1}}, headers=admin)
    assert response.status_code == 422
    assert db_client.get(url, headers=admin).json()["params"] == before["params"]


def test_defaults_are_unchanged_by_the_new_field(db_client: TestClient, team: Team) -> None:
    rule = db_client.get(f"{API}/rules/{KEY}", headers=team.tokens["viewer"]).json()
    assert rule["default_params"]["min_distinct_paths"] == 10
    assert rule["default_params"]["window_seconds"] == 300
    assert rule["default_params"]["severity"]["tiers"][0]["min_count"] == 15
