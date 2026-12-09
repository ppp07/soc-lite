# ruff: noqa: E501  (event tables are kept one event per line for review)
"""E-commerce detections end to end through the real API (Day 24).

Events have the exact shape the APORIA storefront sends (docs/ecommerce-detection-coverage.md):
fixed descriptions, a pseudonymous ``acct-`` handle in ``metadata.username``, a ``fingerprint`` per event.
Path: register source + key -> ingest -> real detection run -> alerts -> incident correlation.
Nothing is mocked and nothing real is used: synthetic events, throwaway database.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API, ingest

pytestmark = pytest.mark.mongo

ALICE = "acct-0123456789abcdef"
BOB = "acct-fedcba9876543210"
CAROL = "acct-00000000000000aa"

# action -> (category, outcome, severity, fixed description, source_app)
SHAPES: dict[str, tuple[str, str, str, str, str]] = {
    "login": ("authentication", "failure", "low", "Customer sign-in failed: wrong email or password", "aporia-web"),
    "account_registered": ("other", "success", "info", "New customer account registered", "aporia-web"),
    "email_verified": ("other", "success", "info", "Customer email address verified", "aporia-web"),
    "checkout_failed": ("other", "failure", "low", "Order was not placed", "aporia-web"),
    "checkout_flagged": ("other", "unknown", "medium", "Checkout flagged by APORIA's own checks", "aporia-web"),
    "inventory_manipulation_attempt": ("other", "failure", "medium", "Cart request with an impossible quantity was submitted", "aporia-web"),
    "order_transition_rejected": ("other", "failure", "low", "Order status change was refused", "aporia-web"),
    "admin_access_denied": ("web", "failure", "medium", "Signed-in non-staff user requested an admin page", "aporia-admin"),
    "admin_action_denied": ("web", "failure", "medium", "Administrative action refused: missing sign-in or permission", "aporia-admin"),
    "customer_resource_access_denied": ("web", "failure", "medium", "Customer requested a resource that belongs to another customer", "aporia-web"),
    "auth_rate_limited": ("web", "failure", "medium", "Authentication request refused: rate limit exceeded", "aporia-web"),
    "admin_action": ("system", "success", "info", "Privileged administrative change committed", "aporia-admin"),
    "integration_check": ("system", "success", "info", "APORIA to SOC-Lite connectivity check", "aporia-admin"),
}  # fmt: skip


def aporia(action: str, user: str | None, *, ago: float = 30, ip: str = "203.0.113.50", meta: dict[str, Any] | None = None, fp: str | None = None) -> dict[str, Any]:  # fmt: skip
    category, outcome, severity, description, app = SHAPES[action]
    metadata: dict[str, Any] = {"environment": "test", "method": "POST", **(meta or {})}
    if user:
        metadata["username"] = user
    return {
        "timestamp": (datetime.now(UTC) - timedelta(seconds=ago)).isoformat(),
        "category": category,
        "action": action,
        "outcome": outcome,
        "severity": severity,
        "description": description,
        "source_ip": ip,
        "source_app": app,
        "fingerprint": fp or f"{app}:test:{uuid.uuid4()}",
        "metadata": metadata,
    }


def burst(action: str, user: str | None, n: int, *, start: float = 120, step: float = 5, **kw: Any) -> list[dict[str, Any]]:  # fmt: skip
    """n events spread over time; ``start`` seconds ago for the first one."""
    return [aporia(action, user, ago=start - i * step, **kw) for i in range(n)]


@pytest.fixture
def key(db_client: TestClient, team: Team) -> str:
    source = db_client.post(
        f"{API}/sources",
        json={
            "name": "aporia-test",
            "kind": "webhook",
            "allowed_apps": ["aporia-web", "aporia-admin"],
        },
        headers=team.tokens["admin"],
    ).json()
    created = db_client.post(
        f"{API}/sources/{source['id']}/keys", json={"name": "k"}, headers=team.tokens["admin"]
    )
    assert created.status_code == 201, created.text
    return str(created.json()["api_key"])


class Flow:
    def __init__(self, client: TestClient, team: Team, key: str) -> None:
        self.client, self.team, self.key = client, team, key

    def send(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        r = ingest(self.client, self.key, events)
        assert r.status_code in (201, 207), r.text
        body: dict[str, Any] = r.json()
        return body

    def detect(self) -> dict[str, Any]:
        r = self.client.post(f"{API}/detection/run", headers=self.team.tokens["admin"])
        assert r.status_code == 200, r.text
        body: dict[str, Any] = r.json()
        return body

    def alerts(self, rule_prefix: str = "ecommerce.") -> list[dict[str, Any]]:
        r = self.client.get(
            f"{API}/alerts", params={"limit": 200}, headers=self.team.tokens["viewer"]
        )
        assert r.status_code == 200, r.text
        return [a for a in r.json()["items"] if a["rule_key"].startswith(rule_prefix)]

    def all_alerts(self) -> list[dict[str, Any]]:
        return self.alerts("")

    def events(self, **params: str) -> list[dict[str, Any]]:
        r = self.client.get(
            f"{API}/events", params={"limit": 200, **params}, headers=self.team.tokens["viewer"]
        )
        assert r.status_code == 200, r.text
        items: list[dict[str, Any]] = r.json()["items"]
        return items


@pytest.fixture
def flow(db_client: TestClient, team: Team, key: str) -> Flow:
    return Flow(db_client, team, key)


def only(alerts: list[dict[str, Any]], rule: str, user: str) -> dict[str, Any]:
    found = [a for a in alerts if a["rule_key"] == rule and user in a["entities"]["users"]]
    assert len(found) == 1, [(a["rule_key"], a["entities"]) for a in alerts]
    return found[0]


# --- suspicious behaviour is detected, with severity and evidence ---------------------------------


@pytest.mark.parametrize(
    ("action", "rule", "n", "severity"),
    [
        ("checkout_failed", "ecommerce.checkout_failure_burst", 6, "medium"),
        ("inventory_manipulation_attempt", "ecommerce.inventory_manipulation", 5, "medium"),
        ("order_transition_rejected", "ecommerce.order_transition_abuse", 3, "low"),
        ("admin_access_denied", "ecommerce.admin_access_abuse", 3, "medium"),
        ("admin_action_denied", "ecommerce.admin_access_abuse", 10, "high"),
        ("customer_resource_access_denied", "ecommerce.resource_access_probing", 3, "medium"),
        ("checkout_flagged", "ecommerce.checkout_flagged", 1, "medium"),
    ],
)
def test_suspicious_pattern_raises_the_right_alert_with_stored_evidence(
    flow: Flow, action: str, rule: str, n: int, severity: str
) -> None:
    meta = {"reason": "new_account_high_value"} if action == "checkout_flagged" else None
    sent = flow.send(burst(action, ALICE, n, meta=meta))
    assert sent["accepted"] == n
    flow.detect()
    alert = only(flow.alerts(), rule, ALICE)
    assert alert["severity"] == severity
    assert alert["count"] == n
    assert alert["entities"]["users"] == [ALICE]
    assert alert["severity_reason"]
    assert alert["title"]
    assert "@" not in alert["description"]
    # the evidence ids resolve to the events APORIA sent, and only those
    stored = {e["id"]: e for e in flow.events(action=action)}
    assert set(alert["evidence_event_ids"]) == set(stored)
    assert all(stored[i]["metadata"]["username"] == ALICE for i in alert["evidence_event_ids"])


def test_the_storefronts_repeated_failure_flag_is_not_reported_a_second_time(flow: Flow) -> None:
    """Regression for the scan projection: ``metadata.reason`` must survive the trip through
    MongoDB, or the flag would raise an alert on top of the failures it summarises."""
    events = burst("checkout_failed", ALICE, 3)
    events.append(aporia("checkout_flagged", ALICE, ago=10, meta={"reason": "repeated_failures"}))
    assert flow.send(events)["accepted"] == 4
    flow.detect()
    alerts = flow.alerts()
    assert only(alerts, "ecommerce.checkout_failure_burst", ALICE)["count"] == 3
    assert [a for a in alerts if a["rule_key"] == "ecommerce.checkout_flagged"] == []
    # a flag for any other reason is still reported
    flow.send([aporia("checkout_flagged", BOB, meta={"reason": "new_account_high_value"})])
    flow.detect()
    assert only(flow.alerts(), "ecommerce.checkout_flagged", BOB)["severity"] == "medium"


def test_unauthenticated_rate_limit_abuse_is_attributed_to_the_address(flow: Flow) -> None:
    flow.send(burst("auth_rate_limited", None, 12, ip="198.51.100.77"))
    flow.detect()
    [alert] = [a for a in flow.alerts() if a["rule_key"] == "ecommerce.auth_rate_limit_abuse"]
    assert alert["severity"] == "medium"
    assert alert["entities"]["ips"] == ["198.51.100.77"]
    assert alert["entities"]["users"] == []


# --- legitimate behaviour raises nothing -----------------------------------------------------------


def test_ordinary_customer_activity_produces_no_alerts_at_all(flow: Flow) -> None:
    ordinary = [
        aporia("account_registered", BOB, ago=300, meta={"email_domain": "example.org"}),
        aporia("email_verified", BOB, ago=280),
        aporia(
            "login", BOB, ago=200, meta={"reason": "invalid_credentials", "status_code": 401}
        ),  # one typo
        aporia(
            "checkout_failed", ALICE, ago=100, meta={"reason": "price_changed"}
        ),  # then recovery
        aporia("admin_access_denied", CAROL, ago=90),  # one refusal
        aporia("customer_resource_access_denied", CAROL, ago=80),
        aporia("order_transition_rejected", ALICE, ago=70),
        aporia("inventory_manipulation_attempt", BOB, ago=60),
        aporia("auth_rate_limited", None, ago=50),
        aporia("admin_action", ALICE, ago=40, meta={"audit_action": "product.update"}),
        aporia("integration_check", None, ago=30),
    ]
    assert flow.send(ordinary)["accepted"] == len(ordinary)
    run = flow.detect()
    assert run["rule_errors"] == 0
    assert run["detection_errors"] == 0
    assert flow.all_alerts() == []


def test_every_aporia_event_kind_is_accepted_and_searchable(flow: Flow) -> None:
    events = [aporia(action, ALICE) for action in SHAPES]
    assert flow.send(events)["accepted"] == len(SHAPES)
    for action in SHAPES:
        found = flow.events(action=action)
        assert len(found) == 1, action
        assert found[0]["metadata"]["username"] == ALICE


# --- thresholds, windows and accounts ---------------------------------------------------------------


def test_threshold_boundary_then_the_alert_grows_instead_of_duplicating(flow: Flow) -> None:
    flow.send(burst("checkout_failed", ALICE, 2))
    flow.detect()
    assert flow.alerts() == []  # one below the threshold
    flow.send([aporia("checkout_failed", ALICE, ago=20)])
    flow.detect()
    alert = only(flow.alerts(), "ecommerce.checkout_failure_burst", ALICE)  # exactly the threshold
    assert (alert["severity"], alert["count"]) == ("low", 3)
    flow.detect()
    flow.detect()  # repeated runs change nothing
    assert len(flow.alerts()) == 1
    flow.send(burst("checkout_failed", ALICE, 3, start=15, step=2))
    flow.detect()
    grown = only(flow.alerts(), "ecommerce.checkout_failure_burst", ALICE)
    assert grown["id"] == alert["id"]  # the same alert, merged
    assert (grown["severity"], grown["count"]) == ("medium", 6)


def test_other_accounts_do_not_contaminate_each_other(flow: Flow) -> None:
    flow.send(burst("checkout_failed", ALICE, 2) + burst("checkout_failed", BOB, 2, start=119))
    flow.detect()
    assert flow.alerts() == []  # four failures in total, but never three for one account
    flow.send([aporia("checkout_failed", ALICE, ago=10)])
    flow.detect()
    alerts = flow.alerts()
    assert [a["entities"]["users"] for a in alerts] == [[ALICE]]


def test_one_account_from_several_addresses_is_one_alert(flow: Flow) -> None:
    events = [
        aporia("customer_resource_access_denied", ALICE, ago=60 - i, ip=f"198.51.100.{i + 1}")
        for i in range(4)
    ]
    flow.send(events)
    flow.detect()
    alert = only(flow.alerts(), "ecommerce.resource_access_probing", ALICE)
    assert alert["count"] == 4
    assert len(alert["entities"]["ips"]) == 4


def test_events_outside_the_window_do_not_add_up(flow: Flow) -> None:
    spread = [
        aporia("checkout_failed", ALICE, ago=1500 - i * 400) for i in range(3)
    ]  # 800 s apart > 600 s
    flow.send(spread)
    flow.detect()
    assert flow.alerts() == []


# --- delivery realities: retries, late and out-of-order arrival -------------------------------------


def test_a_retried_batch_is_stored_once_and_cannot_inflate_a_count(flow: Flow) -> None:
    batch = burst("checkout_failed", ALICE, 2)
    flow.send(batch)
    replay = flow.send(batch)
    assert (replay["accepted"], replay["duplicates"]) == (0, 2)
    flow.detect()
    assert flow.alerts() == []  # a replay of two events is still two events
    flow.send([aporia("checkout_failed", ALICE, ago=10)])
    flow.send(batch)  # and again
    flow.detect()
    assert only(flow.alerts(), "ecommerce.checkout_failure_burst", ALICE)["count"] == 3


def test_out_of_order_delivery_gives_the_same_detection(flow: Flow) -> None:
    events = burst("admin_access_denied", BOB, 4)
    flow.send(list(reversed(events)))
    flow.detect()
    alert = only(flow.alerts(), "ecommerce.admin_access_abuse", BOB)
    assert alert["count"] == 4
    first = datetime.fromisoformat(alert["first_seen"])
    last = datetime.fromisoformat(alert["last_seen"])
    assert first < last


def test_late_arrivals_older_than_the_scan_span_are_still_detected(flow: Flow) -> None:
    late = burst(
        "customer_resource_access_denied", BOB, 3, start=3600, step=10
    )  # an hour old, delivered now
    flow.send(late)
    run = flow.detect()
    assert run["late_events_evaluated"] >= 3
    alert = only(flow.alerts(), "ecommerce.resource_access_probing", BOB)
    assert alert["count"] == 3


# --- incident visibility -------------------------------------------------------------------------


def test_related_ecommerce_alerts_for_one_account_open_one_incident(flow: Flow) -> None:
    flow.send(
        burst("admin_access_denied", ALICE, 3)
        + burst("customer_resource_access_denied", ALICE, 3, start=100)
    )
    flow.send(
        burst("admin_access_denied", BOB, 3, start=110, ip="198.51.100.9")
    )  # unrelated account and address
    flow.detect()
    assert len(flow.alerts()) == 3
    r = flow.client.post(f"{API}/incidents/correlate", headers=flow.team.tokens["admin"])
    assert r.status_code == 200, r.text
    incidents = flow.client.get(f"{API}/incidents", headers=flow.team.tokens["viewer"]).json()[
        "items"
    ]
    assert len(incidents) == 1
    assert incidents[0]["entities"]["users"] == [ALICE]
    assert incidents[0]["alert_count"] == 2
    detail = flow.client.get(
        f"{API}/incidents/{incidents[0]['id']}", headers=flow.team.tokens["viewer"]
    ).json()
    assert {c["method"] for c in detail["correlation"]} == {"auto"}
    assert any(
        s == {"type": "account", "value": ALICE}
        for c in detail["correlation"]
        for s in c["signals"]
    )


def test_a_single_low_alert_never_opens_an_incident(flow: Flow) -> None:
    flow.send(burst("order_transition_rejected", ALICE, 3))
    flow.detect()
    flow.client.post(f"{API}/incidents/correlate", headers=flow.team.tokens["admin"])
    assert (
        flow.client.get(f"{API}/incidents", headers=flow.team.tokens["viewer"]).json()["items"]
        == []
    )


# --- controls are intact --------------------------------------------------------------------------


def test_a_source_key_cannot_send_apps_outside_its_allow_list(flow: Flow) -> None:
    rogue = aporia("checkout_failed", ALICE) | {"source_app": "someone-else"}
    r = ingest(flow.client, flow.key, [rogue])
    assert r.status_code in (207, 422)
    assert r.json()["accepted"] == 0 if r.status_code == 207 else True
    assert flow.events(action="checkout_failed") == []


def test_invalid_events_are_rejected_without_blocking_valid_ones(flow: Flow) -> None:
    good = aporia("checkout_failed", ALICE)
    bad = aporia("checkout_failed", ALICE) | {"severity": "catastrophic"}
    r = ingest(flow.client, flow.key, [good, bad])
    assert r.status_code == 207
    assert (r.json()["accepted"], r.json()["rejected"]) == (1, 1)
    assert len(flow.events(action="checkout_failed")) == 1


def test_missing_or_wrong_key_is_rejected_and_stores_nothing(
    db_client: TestClient, key: str, team: Team, flow: Flow
) -> None:
    _ = team
    event = [aporia("checkout_failed", ALICE)]
    assert ingest(db_client, "not-a-real-key-0123456789abcdef", event).status_code == 401
    assert db_client.post(f"{API}/ingest/events", json={"events": event}).status_code == 401
    assert flow.events(action="checkout_failed") == []
