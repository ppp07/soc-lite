"""Detection API end to end: ingest events, run the engine, read alerts, manage rules."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.integration.helpers import (
    API,
    Seeder,
    bearer,
    create_api_key,
    ingest,
    make_event,
)

pytestmark = pytest.mark.mongo

ATTACKER = "203.0.113.9"


def stamp(seconds_ago: float) -> str:
    return (datetime.now(UTC) - timedelta(seconds=seconds_ago)).isoformat()


@pytest.fixture
def tokens(seed: Seeder, db_client: TestClient) -> dict[str, dict[str, str]]:
    for name, role in (("vera", "viewer"), ("ann", "analyst"), ("root", "admin")):
        seed.user(name, role)
    return {
        "viewer": bearer(db_client, "vera"),
        "analyst": bearer(db_client, "ann"),
        "admin": bearer(db_client, "root"),
    }


def failed_logins(n: int, ip: str = ATTACKER) -> list[dict[str, Any]]:
    return [
        make_event(
            timestamp=stamp(120 - i * 0.5),
            source_ip=ip,
            metadata={"username": "root"},
            fingerprint=f"{ip}-{i}",
        )
        for i in range(n)
    ]


@pytest.fixture
def attacked(db_client: TestClient, tokens: dict[str, dict[str, str]]) -> dict[str, Any]:
    key = create_api_key(db_client, tokens["admin"])
    assert ingest(db_client, key, failed_logins(25)).status_code == 201
    assert ingest(db_client, key, failed_logins(6, "198.51.100.77")).status_code == 201
    run = db_client.post(f"{API}/detection/run", headers=tokens["admin"])
    assert run.status_code == 200, run.text
    return {"key": key, "run": run.json()}


# --- authorization ---------------------------------------------------------------------------


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin"])
def test_every_role_can_read_rules_and_alerts(
    db_client: TestClient, tokens: dict[str, dict[str, str]], role: str
) -> None:
    headers = tokens[role]
    assert db_client.get(f"{API}/rules", headers=headers).status_code == 200
    assert db_client.get(f"{API}/rules/auth.brute_force", headers=headers).status_code == 200
    assert db_client.get(f"{API}/alerts", headers=headers).status_code == 200


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_only_admin_can_change_rules_or_run_detection(
    db_client: TestClient, tokens: dict[str, dict[str, str]], seed: Seeder, role: str
) -> None:
    headers = tokens[role]
    patch = db_client.patch(
        f"{API}/rules/auth.brute_force", json={"enabled": False}, headers=headers
    )
    assert patch.status_code == 403
    assert db_client.post(f"{API}/detection/run", headers=headers).status_code == 403
    rule = db_client.get(f"{API}/rules/auth.brute_force", headers=headers).json()
    assert rule["enabled"] is True
    assert len(seed.audit(action="authz.denied")) == 2


def test_anonymous_and_ingest_keys_are_rejected(
    db_client: TestClient, tokens: dict[str, dict[str, str]]
) -> None:
    key = create_api_key(db_client, tokens["admin"])
    for method, path in (
        ("get", "/rules"),
        ("get", "/alerts"),
        ("patch", "/rules/auth.brute_force"),
        ("post", "/detection/run"),
    ):
        assert db_client.request(method.upper(), f"{API}{path}", json={}).status_code == 401
        keyed = db_client.request(method.upper(), f"{API}{path}", headers={"X-API-Key": key})
        assert keyed.status_code == 401  # machine credentials are not human credentials


def test_forged_bearer_is_rejected(db_client: TestClient) -> None:
    headers = {"Authorization": "Bearer not.a.jwt"}
    assert db_client.get(f"{API}/alerts", headers=headers).status_code == 401


# --- rules -----------------------------------------------------------------------------------


def test_rules_listing_exposes_config_and_mitre(
    db_client: TestClient, tokens: dict[str, dict[str, str]]
) -> None:
    items = db_client.get(f"{API}/rules", headers=tokens["viewer"]).json()["items"]
    original = {
        "auth.repeated_failed_login",
        "auth.brute_force",
        "auth.success_after_failures",
        "auth.multiple_source_ips",
        "auth.unusual_source_ip",
        "events.high_volume",
        "access.repeated_denied",
    }
    long_horizon = {
        "auth.slow_brute_force",
        "auth.password_spray",
        "auth.distributed_brute_force",
    }
    web_on = {"web.suspicious_requests", "web.not_found_scan"}
    web_off = {"web.server_errors"}
    geo = {"auth.new_country_login", "auth.impossible_travel"}
    ecommerce = {
        "ecommerce.checkout_failure_burst",
        "ecommerce.checkout_flagged",
        "ecommerce.inventory_manipulation",
        "ecommerce.order_transition_abuse",
        "ecommerce.admin_access_abuse",
        "ecommerce.resource_access_probing",
        "ecommerce.auth_rate_limit_abuse",
    }
    assert {r["key"] for r in items} == original | long_horizon | web_on | web_off | geo | ecommerce
    assert all(r["enabled"] for r in items if r["key"] in ecommerce)
    # The original and default-on web rules are enabled; the long-horizon rules and the 5xx rule
    # ship disabled until an admin opts in.
    assert all(r["enabled"] for r in items if r["key"] in original | web_on)
    assert all(r["enabled"] is False for r in items if r["key"] in web_off)
    for r in (r for r in items if r["key"] in web_on | web_off):
        assert r["lookback_seconds"] == 300
        assert r["params"] == r["default_params"]
    suspicious = next(r for r in items if r["key"] == "web.suspicious_requests")
    assert {m["technique_id"] for m in suspicious["mitre"]} == {"T1190", "T1595.002"}
    notfound = next(r for r in items if r["key"] == "web.not_found_scan")
    assert [m["technique_id"] for m in notfound["mitre"]] == ["T1595.003"]
    assert next(r for r in items if r["key"] == "web.server_errors")["mitre_unmapped_reason"]
    for r in (r for r in items if r["key"] in long_horizon):
        assert r["enabled"] is False
        assert r["lookback_seconds"] == 86_400
        assert r["mitre"]
        assert r["params"] == r["default_params"]
    for r in (r for r in items if r["key"] in geo):  # need a GeoIP database: off until enabled
        assert r["enabled"] is False
        assert r["mitre"]
        assert r["params"] == r["default_params"]
    brute = next(r for r in items if r["key"] == "auth.brute_force")
    assert brute["enabled"] is True
    assert brute["mitre"][0]["technique_id"] == "T1110"
    assert brute["mitre"][0]["tactic_id"] == "TA0006"
    assert brute["mitre"][0]["explanation"]
    assert brute["params"] == brute["default_params"]
    volume = next(r for r in items if r["key"] == "events.high_volume")
    assert volume["mitre"] == []
    assert volume["mitre_unmapped_reason"]


def test_unknown_rule_is_404(db_client: TestClient, tokens: dict[str, dict[str, str]]) -> None:
    assert db_client.get(f"{API}/rules/nope", headers=tokens["viewer"]).status_code == 404
    patch = db_client.patch(f"{API}/rules/nope", json={"enabled": True}, headers=tokens["admin"])
    assert patch.status_code == 404


def test_admin_can_disable_and_reenable_with_audit(
    db_client: TestClient, tokens: dict[str, dict[str, str]], seed: Seeder
) -> None:
    url = f"{API}/rules/auth.brute_force"
    off = db_client.patch(url, json={"enabled": False}, headers=tokens["admin"])
    assert off.status_code == 200
    assert off.json()["enabled"] is False
    assert off.json()["updated_by"]
    assert db_client.get(url, headers=tokens["viewer"]).json()["enabled"] is False
    assert db_client.patch(url, json={"enabled": True}, headers=tokens["admin"]).status_code == 200
    actions = sorted(a["action"] for a in seed.audit(target_id="auth.brute_force"))
    assert actions == ["rule.disable", "rule.enable"]


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"enabled": "maybe"},
        {"unexpected": 1},
        {"params": {"window_seconds": 1}},
        {"params": {"window_seconds": 10**9}},
        {"params": {"nope": 1}},
        {"params": {"severity": {"tiers": [{"min_count": 5, "severity": "bogus"}]}}},
        {
            "params": {
                "severity": {
                    "tiers": [
                        {"min_count": 9, "severity": "high"},
                        {"min_count": 3, "severity": "low"},
                    ]
                }
            }
        },
        {"params": {"$set": {"x": 1}}},
        {"params": "string"},
    ],
)
def test_invalid_rule_updates_are_rejected_and_change_nothing(
    db_client: TestClient, tokens: dict[str, dict[str, str]], body: dict[str, Any]
) -> None:
    url = f"{API}/rules/auth.brute_force"
    response = db_client.patch(url, json=body, headers=tokens["admin"])
    assert response.status_code == 422
    after = db_client.get(url, headers=tokens["admin"]).json()
    assert after["params"] == after["default_params"]
    assert after["enabled"] is True
    assert after["updated_at"] is None


def test_params_update_is_partial_and_audited(
    db_client: TestClient, tokens: dict[str, dict[str, str]], seed: Seeder
) -> None:
    url = f"{API}/rules/auth.brute_force"
    response = db_client.patch(
        url, json={"params": {"window_seconds": 120}}, headers=tokens["admin"]
    )
    assert response.status_code == 200
    body = response.json()
    assert body["params"]["window_seconds"] == 120
    assert body["params"]["severity"] == body["default_params"]["severity"]
    assert body["lookback_seconds"] == 120
    [record] = seed.audit(action="rule.params_update")
    assert record["details"]["params"]["window_seconds"] == 120


# --- run + alerts ----------------------------------------------------------------------------


def test_end_to_end_ingest_detect_alert(
    db_client: TestClient, tokens: dict[str, dict[str, str]], attacked: dict[str, Any]
) -> None:
    run = attacked["run"]
    assert run["alerts_created"] == 3  # two rules fire for the attacker, one for the minor IP
    assert run["rule_errors"] == 0
    headers = tokens["viewer"]
    brute = db_client.get(
        f"{API}/alerts", params={"rule_key": "auth.brute_force"}, headers=headers
    ).json()["items"]
    assert len(brute) == 1
    alert = brute[0]
    assert (alert["severity"], alert["status"], alert["count"]) == ("high", "new", 25)
    assert alert["entities"] == {"ips": [ATTACKER], "users": ["root"]}
    assert len(alert["evidence_event_ids"]) == 25
    assert alert["mitre"][0]["technique_id"] == "T1110"
    assert alert["severity_reason"]
    assert not {"_id", "fingerprint", "severity_rank", "entity_key"} & set(alert)

    detail = db_client.get(f"{API}/alerts/{alert['id']}", headers=headers).json()
    assert len(detail["evidence"]) == 25
    assert {e["id"] for e in detail["evidence"]} == set(alert["evidence_event_ids"])
    assert all("raw" not in e for e in detail["evidence"])
    assert detail["rule_params"]["window_seconds"] == 300


def test_second_run_does_not_duplicate_alerts(
    db_client: TestClient, tokens: dict[str, dict[str, str]], attacked: dict[str, Any]
) -> None:
    again = db_client.post(f"{API}/detection/run", headers=tokens["admin"]).json()
    assert again["alerts_created"] == 0
    assert again["alerts_unchanged"] == 3
    total = db_client.get(f"{API}/alerts", headers=tokens["viewer"]).json()["items"]
    assert len(total) == 3


def test_new_events_extend_existing_alert(
    db_client: TestClient, tokens: dict[str, dict[str, str]], attacked: dict[str, Any]
) -> None:
    more = [
        make_event(timestamp=stamp(30 - i), source_ip=ATTACKER, fingerprint=f"more-{i}")
        for i in range(5)
    ]
    assert ingest(db_client, attacked["key"], more).status_code == 201
    run = db_client.post(f"{API}/detection/run", headers=tokens["admin"]).json()
    assert run["alerts_created"] == 0
    assert run["alerts_updated"] >= 1
    brute = db_client.get(
        f"{API}/alerts", params={"rule_key": "auth.brute_force"}, headers=tokens["viewer"]
    ).json()["items"]
    assert [a["count"] for a in brute] == [30]


def test_disabled_rule_produces_no_new_alerts(
    db_client: TestClient, tokens: dict[str, dict[str, str]]
) -> None:
    assert (
        db_client.patch(
            f"{API}/rules/auth.brute_force", json={"enabled": False}, headers=tokens["admin"]
        ).status_code
        == 200
    )
    key = create_api_key(db_client, tokens["admin"])
    assert ingest(db_client, key, failed_logins(25)).status_code == 201
    run = db_client.post(f"{API}/detection/run", headers=tokens["admin"]).json()
    assert run["rules_evaluated"] == 15
    rules = {
        a["rule_key"]
        for a in db_client.get(f"{API}/alerts", headers=tokens["viewer"]).json()["items"]
    }
    assert rules == {"auth.repeated_failed_login"}


def test_alert_filters(
    db_client: TestClient, tokens: dict[str, dict[str, str]], attacked: dict[str, Any]
) -> None:
    headers = tokens["viewer"]

    def ids(**params: Any) -> list[str]:
        response = db_client.get(f"{API}/alerts", params=params, headers=headers)
        assert response.status_code == 200, response.text
        return [a["rule_key"] for a in response.json()["items"]]

    assert ids(severity="high") == ["auth.brute_force"]
    assert len(ids(severity=["low", "medium"])) == 2
    assert ids(min_severity="high") == ["auth.brute_force"]
    assert len(ids(status="new")) == 3
    assert ids(status="resolved") == []
    assert ids(technique_id="T1110") == ["auth.brute_force"]
    assert len(ids(ip=ATTACKER)) == 2
    assert len(ids(ip="198.51.100.77")) == 1
    assert ids(rule_key="auth.unusual_source_ip") == []
    future = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    assert ids(**{"from": future}) == []
    assert len(ids(**{"to": future})) == 3


@pytest.mark.parametrize(
    "params",
    [
        {"severity": "urgent"},
        {"status": "closed"},
        {"min_severity": "x"},
        {"ip": "999.1.1.1"},
        {"technique_id": "1110"},
        {"rule_key": "A B"},
        {"rule_key": {"$ne": ""}},
        {"limit": 0},
        {"limit": 10_000},
        {"sort": "severity"},
        {"cursor": "garbage"},
        {"from": "2026-01-01T00:00:00"},
        {"from": "2026-02-01T00:00:00Z", "to": "2026-01-01T00:00:00Z"},
        {"bogus": 1},
        {"status[$ne]": "x"},
    ],
)
def test_invalid_alert_queries_are_422(
    db_client: TestClient, tokens: dict[str, dict[str, str]], params: dict[str, Any]
) -> None:
    response = db_client.get(f"{API}/alerts", params=params, headers=tokens["viewer"])
    assert response.status_code == 422


def test_alert_pagination_covers_everything_once(
    db_client: TestClient, tokens: dict[str, dict[str, str]], attacked: dict[str, Any]
) -> None:
    for sort in ("-created_at", "created_at"):
        seen: list[str] = []
        cursor = None
        while True:
            params: dict[str, Any] = {"limit": 1, "sort": sort}
            if cursor:
                params["cursor"] = cursor
            body = db_client.get(f"{API}/alerts", params=params, headers=tokens["viewer"]).json()
            seen += [a["id"] for a in body["items"]]
            cursor = body["next_cursor"]
            if cursor is None:
                break
        assert len(seen) == 3
        assert len(set(seen)) == 3
    # A cursor is bound to the sort order it was issued for.
    first = db_client.get(f"{API}/alerts", params={"limit": 1}, headers=tokens["viewer"]).json()
    wrong = db_client.get(
        f"{API}/alerts",
        params={"limit": 1, "sort": "created_at", "cursor": first["next_cursor"]},
        headers=tokens["viewer"],
    )
    assert wrong.status_code == 422


@pytest.mark.parametrize("alert_id", ["nope", "507f1f77bcf86cd799439011", "%7B%24ne%3A1%7D"])
def test_unknown_alert_ids_are_404(
    db_client: TestClient, tokens: dict[str, dict[str, str]], alert_id: str
) -> None:
    assert db_client.get(f"{API}/alerts/{alert_id}", headers=tokens["viewer"]).status_code == 404


def test_alerts_cannot_be_modified_through_the_api(
    db_client: TestClient, tokens: dict[str, dict[str, str]], attacked: dict[str, Any]
) -> None:
    alert = db_client.get(f"{API}/alerts", headers=tokens["admin"]).json()["items"][0]
    url = f"{API}/alerts/{alert['id']}"
    for method in ("PATCH", "PUT", "DELETE", "POST"):
        response = db_client.request(
            method, url, json={"status": "resolved"}, headers=tokens["admin"]
        )
        assert response.status_code == 405
    assert db_client.post(f"{API}/alerts", json={}, headers=tokens["admin"]).status_code == 405


def test_run_is_audited(
    db_client: TestClient, tokens: dict[str, dict[str, str]], attacked: dict[str, Any], seed: Seeder
) -> None:
    _ = attacked
    [record] = seed.audit(action="detection.run")
    assert record["details"]["alerts_created"] == 3


def test_run_without_events_is_a_clean_noop(
    db_client: TestClient, tokens: dict[str, dict[str, str]]
) -> None:
    run = db_client.post(f"{API}/detection/run", headers=tokens["admin"]).json()
    assert run["detections"] == 0
    assert run["alerts_created"] == 0


def test_failed_run_is_audited_as_failure(
    db_client: TestClient,
    tokens: dict[str, dict[str, str]],
    seed: Seeder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def boom(*_args: Any, **_kwargs: Any) -> None:
        msg = "simulated failure"
        raise RuntimeError(msg)

    monkeypatch.setattr("app.modules.detection.service.DetectionService.run", boom)
    response = db_client.post(f"{API}/detection/run", headers=tokens["admin"])
    assert response.status_code == 500
    assert "simulated" not in response.text  # no internals leak
    [record] = seed.audit(action="detection.run")
    assert record["outcome"] == "failure"


def web_events(n: int, *, path: str, ip: str, status: int = 404) -> list[dict[str, Any]]:
    """What the nginx collector sends: category web, source_app nginx, action http_request."""
    return [
        make_event(
            timestamp=stamp(120 - i * 0.5),
            category="web",
            action="http_request",
            outcome="failure",
            severity="info",
            source_ip=ip,
            source_app="nginx",
            metadata={"status_code": status, "method": "GET", "path": path(i)}
            if callable(path)
            else {"status_code": status, "method": "GET", "path": path},
            fingerprint=f"web-{ip}-{status}-{i}",
        )
        for i in range(n)
    ]


def test_nginx_events_raise_web_alerts_end_to_end(
    db_client: TestClient, tokens: dict[str, dict[str, str]]
) -> None:
    key = create_api_key(db_client, tokens["admin"])
    probe, scan = "198.51.100.31", "198.51.100.32"
    batch = web_events(6, path="/.env", ip=probe)
    batch += web_events(20, path=lambda i: f"/missing-{i}", ip=scan)  # type: ignore[arg-type]
    assert ingest(db_client, key, batch).status_code == 201
    run = db_client.post(f"{API}/detection/run", headers=tokens["admin"])
    assert run.status_code == 200, run.text
    alerts = db_client.get(f"{API}/alerts", headers=tokens["viewer"]).json()["items"]
    by_rule = {a["rule_key"]: a for a in alerts}
    assert by_rule["web.suspicious_requests"]["count"] == 6
    assert by_rule["web.not_found_scan"]["count"] == 20
    assert "web.server_errors" not in by_rule  # ships disabled
    assert {m["technique_id"] for m in by_rule["web.not_found_scan"]["mitre"]} == {"T1595.003"}
