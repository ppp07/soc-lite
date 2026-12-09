"""Every rule: positive, negative, boundary and false-positive cases."""

from datetime import timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from app.modules.detection.normalization import NormalizedEvent
from app.modules.detection.rules import RULES_BY_KEY
from app.modules.detection.rules.auth_failures import BruteForce, RepeatedFailedLogin
from app.modules.detection.rules.auth_sources import UnusualSourceIpParams
from app.modules.detection.rules.base import MAX_EVIDENCE, Detection
from app.modules.events.schemas import Severity
from tests.unit.detection.helpers import ATTACKER, T0, ev, evs, fails
from tests.unit.detection.slow_helpers import distributed, spaced, spray

NOW = T0 + timedelta(hours=1)


def run(key: str, events: list[Any], now: Any = NOW, **overrides: Any) -> list[Detection]:
    rule = RULES_BY_KEY[key]
    params = rule.default_params()
    if overrides:
        params = type(params).model_validate({**params.model_dump(), **overrides})
    return rule.evaluate(evs(events), params, now)


# --- auth.repeated_failed_login -------------------------------------------------------------


def test_repeated_failed_login_positive() -> None:
    [d] = run("auth.repeated_failed_login", fails(5, user="alice"))
    assert (d.severity, d.count, d.ips, d.users) == (Severity.LOW, 5, (ATTACKER,), ("alice",))
    assert d.entity_key == f"ip:{ATTACKER}"
    assert len(d.evidence_event_ids) == 5
    assert "5 failed" in d.severity_reason


def test_repeated_failed_login_escalates_with_count() -> None:
    [d] = run("auth.repeated_failed_login", fails(12))
    assert d.severity is Severity.MEDIUM


def test_repeated_failed_login_negatives() -> None:
    assert run("auth.repeated_failed_login", fails(4)) == []  # below threshold
    assert run("auth.repeated_failed_login", fails(5, step=100)) == []  # spread out
    assert run("auth.repeated_failed_login", [ev(i, outcome="success") for i in range(9)]) == []
    assert run("auth.repeated_failed_login", fails(9, category="web")) == []
    assert run("auth.repeated_failed_login", fails(9, outcome="unknown")) == []


def test_repeated_failed_login_is_per_ip() -> None:
    mixed = [ev(i, ip=f"198.51.100.{i}") for i in range(10)]  # 10 IPs, 1 failure each
    assert run("auth.repeated_failed_login", mixed) == []
    two = fails(5) + fails(5, ip="198.51.100.7")
    assert len(run("auth.repeated_failed_login", two)) == 2


def test_two_separate_bursts_are_two_detections() -> None:
    events = fails(5) + fails(5, start=1000)
    assert len(run("auth.repeated_failed_login", events)) == 2


def test_evidence_is_capped() -> None:
    [d] = run("auth.repeated_failed_login", fails(250, step=0.1))
    assert d.count == 250
    assert len(d.evidence_event_ids) == MAX_EVIDENCE


def test_custom_threshold_and_window() -> None:
    sev = {"tiers": [{"min_count": 3, "severity": "high"}]}
    [d] = run("auth.repeated_failed_login", fails(3), severity=sev)
    assert d.severity is Severity.HIGH
    assert (
        run("auth.repeated_failed_login", fails(3, step=30), severity=sev, window_seconds=30) == []
    )


# --- auth.brute_force -----------------------------------------------------------------------


def test_brute_force_positive_and_severity_tiers() -> None:
    [d] = run("auth.brute_force", fails(20))
    assert d.severity is Severity.HIGH
    [d] = run("auth.brute_force", fails(120, step=0.5))
    assert d.severity is Severity.CRITICAL


def test_brute_force_negative_below_threshold_and_normal_noise() -> None:
    assert run("auth.brute_force", fails(19)) == []
    # A busy but healthy login service: many successes are not brute force.
    assert run("auth.brute_force", [ev(i, outcome="success") for i in range(500)]) == []
    # Failures spread over a day from many IPs: no single source is brute forcing.
    spread = [ev(i * 60, ip=f"198.51.100.{i % 200}") for i in range(300)]
    assert run("auth.brute_force", spread) == []


def test_brute_force_and_repeated_failed_login_share_semantics_but_not_defaults() -> None:
    assert BruteForce().default_params().severity.tiers[0].min_count > (
        RepeatedFailedLogin().default_params().severity.tiers[0].min_count
    )


# --- auth.success_after_failures -----------------------------------------------------------


def test_success_after_failures_positive() -> None:
    events = [*fails(10, user="bob"), ev(30, outcome="success", user="bob")]
    [d] = run("auth.success_after_failures", events)
    assert d.severity is Severity.HIGH
    assert d.count == 11
    assert d.last_seen == T0 + timedelta(seconds=30)
    assert d.details["same_username"] == "yes"
    assert d.evidence_event_ids[-1] == d.details["success_event_id"]


def test_success_after_failures_negatives() -> None:
    ok = ev(30, outcome="success")
    assert run("auth.success_after_failures", [*fails(9), ok]) == []  # too few failures
    assert run("auth.success_after_failures", fails(10)) == []  # no success
    late = ev(5000, outcome="success")
    assert run("auth.success_after_failures", [*fails(10), late]) == []  # outside window
    other_ip = ev(30, outcome="success", ip="198.51.100.1")
    assert run("auth.success_after_failures", [*fails(10), other_ip]) == []
    before = ev(-30, outcome="success")  # success preceded the failures
    assert run("auth.success_after_failures", [*fails(10), before]) == []
    logout = ev(30, outcome="success", action="logout")
    assert run("auth.success_after_failures", [*fails(10), logout]) == []


def test_success_after_failures_require_same_username() -> None:
    different = [*fails(10, user="bob"), ev(30, outcome="success", user="carol")]
    assert len(run("auth.success_after_failures", different)) == 1
    assert run("auth.success_after_failures", different, require_same_username=True) == []
    no_user = [*fails(10), ev(30, outcome="success")]
    assert run("auth.success_after_failures", no_user, require_same_username=True) == []


def test_success_in_the_middle_of_a_burst_is_detected() -> None:
    # Stuffing pattern: the IP keeps failing on other accounts after one account succeeds.
    events = [
        *fails(15, user="a"),
        ev(20, outcome="success", user="victim"),
        *fails(15, start=21, user="b"),
    ]
    [d] = run("auth.success_after_failures", events)
    assert d.details["failures"] == 15  # only failures before the success count
    assert d.last_seen == T0 + timedelta(seconds=20)
    assert d.evidence_event_ids[-1] == d.details["success_event_id"]


def test_success_before_the_threshold_is_reached_is_not_flagged() -> None:
    early = ev(2, outcome="success")  # only 2 failures precede it; 10 are needed
    assert run("auth.success_after_failures", [*fails(20), early]) == []


def test_success_after_failures_critical_when_many_failures() -> None:
    [d] = run("auth.success_after_failures", [*fails(40, step=2), ev(100, outcome="success")])
    assert d.severity is Severity.CRITICAL


# --- auth.multiple_source_ips ---------------------------------------------------------------


def logins(ips: list[str], *, user: str = "alice", step: float = 60) -> list[Any]:
    return [ev(i * step, outcome="success", ip=ip, user=user) for i, ip in enumerate(ips)]


def test_multiple_source_ips_positive() -> None:
    [d] = run("auth.multiple_source_ips", logins(["198.51.100.1", "198.51.100.2", "198.51.100.3"]))
    assert d.severity is Severity.MEDIUM
    assert d.users == ("alice",)
    assert d.details["distinct_source_ips"] == 3
    assert len(d.ips) == 3


def test_multiple_source_ips_escalates() -> None:
    [d] = run("auth.multiple_source_ips", logins([f"198.51.100.{i}" for i in range(7)]))
    assert d.severity is Severity.HIGH


def test_multiple_source_ips_negatives() -> None:
    two = logins(["198.51.100.1", "198.51.100.2", "198.51.100.1", "198.51.100.2"])
    assert run("auth.multiple_source_ips", two) == []  # roaming between two IPs is normal
    slow = logins(["198.51.100.1", "198.51.100.2", "198.51.100.3"], step=3000)
    assert run("auth.multiple_source_ips", slow) == []  # spread beyond the window
    no_user = [ev(i, outcome="success", ip=f"198.51.100.{i}") for i in range(5)]
    assert run("auth.multiple_source_ips", no_user) == []  # needs an account name
    failed = [ev(i, outcome="failure", ip=f"198.51.100.{i}", user="alice") for i in range(5)]
    assert run("auth.multiple_source_ips", failed) == []  # only successful logins count


def test_multiple_source_ips_is_per_user() -> None:
    a = logins(["198.51.100.1", "198.51.100.2"], user="alice")
    b = logins(["198.51.100.3", "198.51.100.4"], user="bob")
    assert run("auth.multiple_source_ips", a + b) == []


def test_multiple_source_ips_separate_episodes() -> None:
    first = logins([f"198.51.100.{i}" for i in range(3)])
    second = [
        ev(20_000 + i * 60, outcome="success", ip=f"198.51.101.{i}", user="alice") for i in range(3)
    ]
    assert len(run("auth.multiple_source_ips", first + second, now=T0 + timedelta(days=1))) == 2


# --- auth.unusual_source_ip -----------------------------------------------------------------


def history(n: int = 6, ip: str = "198.51.100.1", user: str = "alice") -> list[Any]:
    # n successful logins spread over the preceding days from one familiar IP.
    return [
        ev(-(i + 1) * 6 * 3600 + 3600 + 60, outcome="success", ip=ip, user=user) for i in range(n)
    ]


def test_unusual_source_ip_positive() -> None:
    new = ev(3300, outcome="success", ip="192.0.2.50", user="alice")  # inside last hour of NOW
    [d] = run("auth.unusual_source_ip", [*history(), new])
    assert d.entity_key == "user:alice|ip:192.0.2.50"
    assert d.severity is Severity.LOW
    assert d.details["prior_logins"] == 6
    assert d.details["known_source_ips"] == 1
    assert d.evidence_event_ids == (new.id,)


def test_unusual_source_ip_negatives() -> None:
    new = ev(3300, outcome="success", ip="192.0.2.50", user="alice")
    assert (
        run(
            "auth.unusual_source_ip",
            [*history(), ev(3300, outcome="success", ip="198.51.100.1", user="alice")],
        )
        == []
    )  # known IP
    assert run("auth.unusual_source_ip", [*history(3), new]) == []  # account not established
    assert run("auth.unusual_source_ip", [new]) == []  # no baseline at all (new user)
    old_new = ev(-3600, outcome="success", ip="192.0.2.50", user="alice")  # older than window
    assert run("auth.unusual_source_ip", [*history(), old_new]) == []
    failed = ev(3300, outcome="failure", ip="192.0.2.50", user="alice")
    assert run("auth.unusual_source_ip", [*history(), failed]) == []
    no_user = ev(3300, outcome="success", ip="192.0.2.50")
    assert run("auth.unusual_source_ip", [*history(), no_user]) == []


def test_unusual_source_ip_alerts_once_per_new_ip() -> None:
    first = ev(3000, outcome="success", ip="192.0.2.50", user="alice")
    again = ev(3300, outcome="success", ip="192.0.2.50", user="alice")
    assert len(run("auth.unusual_source_ip", [*history(), first, again])) == 1


def test_unusual_source_ip_params_bounds() -> None:
    with pytest.raises(ValidationError):
        UnusualSourceIpParams(baseline_days=0)
    with pytest.raises(ValidationError):
        UnusualSourceIpParams(unknown_field=1)  # type: ignore[call-arg]


# --- events.high_volume ---------------------------------------------------------------------


def noise(n: int, **kw: Any) -> list[Any]:
    return [
        ev(i * 0.1, outcome="success", category="network", action="conn", **kw) for i in range(n)
    ]


def test_high_volume_positive_and_tiers() -> None:
    [d] = run("events.high_volume", noise(300))
    assert d.severity is Severity.INFO
    [d] = run("events.high_volume", noise(1200))
    assert d.severity is Severity.LOW
    assert "source_apps" in d.details


def test_high_volume_negative_and_per_ip() -> None:
    assert run("events.high_volume", noise(299)) == []
    two_ips = noise(200) + noise(200, ip="198.51.100.2")
    assert run("events.high_volume", two_ips) == []  # volume is per source


def test_high_volume_min_event_severity_filters_noise() -> None:
    events = noise(400)  # all "low"
    assert run("events.high_volume", events, min_event_severity="high") == []
    high = [ev(i * 0.1, severity="high", category="network", action="c") for i in range(300)]
    assert len(run("events.high_volume", high, min_event_severity="high")) == 1


# --- access.repeated_denied -----------------------------------------------------------------


def denied(n: int, **kw: Any) -> list[Any]:
    kw.setdefault("status", 403)
    return [ev(i, category="web", action="get", outcome="failure", **kw) for i in range(n)]


def test_repeated_denied_positive() -> None:
    [d] = run("access.repeated_denied", denied(10))
    assert d.severity is Severity.LOW
    [d] = run("access.repeated_denied", denied(40))
    assert d.severity is Severity.MEDIUM


def test_repeated_denied_by_action_marker() -> None:
    events = [ev(i, category="file", action="access.denied", outcome="failure") for i in range(10)]
    assert len(run("access.repeated_denied", events)) == 1


def test_repeated_denied_negatives() -> None:
    assert run("access.repeated_denied", denied(9)) == []
    assert run("access.repeated_denied", denied(20, status=404)) == []  # not-found is not denial
    assert run("access.repeated_denied", denied(20, status=200)) == []
    ok = [ev(i, category="web", outcome="success", status=403) for i in range(20)]
    assert run("access.repeated_denied", ok) == []  # outcome says it worked
    assert run("access.repeated_denied", fails(20, status=401)) == []  # login failures excluded


# --- general --------------------------------------------------------------------------------


@pytest.mark.parametrize("key", sorted(RULES_BY_KEY))
def test_rules_accept_empty_input(key: str) -> None:
    assert run(key, []) == []


@pytest.mark.parametrize("key", sorted(RULES_BY_KEY))
def test_default_params_roundtrip_and_reject_unknown_fields(key: str) -> None:
    rule = RULES_BY_KEY[key]
    params = rule.default_params()
    assert rule.params_model.model_validate(params.model_dump()) == params
    with pytest.raises(ValidationError):
        rule.params_model.model_validate({**params.model_dump(), "evil": 1})
    assert rule.lookback(params) > timedelta(0)


def web_req(at: float, *, path: str, status: int = 404) -> NormalizedEvent:
    return ev(
        at,
        category="web",
        action="http_request",
        outcome="failure",
        severity="info",
        app="nginx",
        status=status,
        meta={"path": path, "method": "GET"},
    )


def shop(action: str, n: int, *, category: str = "other") -> list[NormalizedEvent]:
    return [
        ev(
            i,
            category=category,
            action=action,
            outcome="failure",
            app="aporia-web",
            user="acct-0123456789abcdef",
        )
        for i in range(n)
    ]


# Geo rules need a GeoIP database; their well-formedness is checked in test_geo_rules.py.
@pytest.mark.parametrize("key", sorted(k for k, r in RULES_BY_KEY.items() if not r.uses_geo))
def test_detections_are_well_formed(key: str) -> None:
    pools = {
        "auth.repeated_failed_login": fails(30),
        "auth.brute_force": fails(150),
        "auth.success_after_failures": [*fails(12, user="b"), ev(40, outcome="success", user="b")],
        "auth.multiple_source_ips": logins([f"198.51.100.{i}" for i in range(4)]),
        "auth.unusual_source_ip": [
            *history(),
            ev(3300, outcome="success", ip="192.0.2.50", user="alice"),
        ],
        "events.high_volume": noise(400),
        "access.repeated_denied": denied(15),
        "auth.slow_brute_force": spaced(40, ip=ATTACKER),
        "auth.password_spray": spray(12),
        "auth.distributed_brute_force": distributed(10),
        "web.suspicious_requests": [web_req(i, path="/.env") for i in range(5)],
        "web.not_found_scan": [web_req(i, path=f"/p{i}") for i in range(20)],
        "web.server_errors": [web_req(i, path="/api", status=502) for i in range(25)],
        "ecommerce.checkout_failure_burst": shop("checkout_failed", 4),
        "ecommerce.checkout_flagged": shop("checkout_flagged", 1),
        "ecommerce.inventory_manipulation": shop("inventory_manipulation_attempt", 3),
        "ecommerce.order_transition_abuse": shop("order_transition_rejected", 4),
        "ecommerce.admin_access_abuse": shop("admin_access_denied", 4, category="web"),
        "ecommerce.resource_access_probing": shop(
            "customer_resource_access_denied", 4, category="web"
        ),
        "ecommerce.auth_rate_limit_abuse": shop("auth_rate_limited", 4, category="web"),
    }
    [d] = run(
        key,
        pools[key],
        now=T0 + timedelta(hours=24)
        if "slow" in key or "spray" in key or "distributed" in key
        else NOW,
    )
    assert d.rule_key == key
    assert d.title
    assert d.description
    assert d.severity_reason
    assert d.first_seen <= d.last_seen
    assert d.count >= 1
    assert d.evidence_event_ids
    assert d.entity_key
    assert d.window > timedelta(0)
