"""Long-horizon rules (SYNTHETIC events): positives, negatives, boundaries, guards and bounds."""

import time
from datetime import timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from app.modules.detection.mitre import mitre_for
from app.modules.detection.rules import ALL_RULES, RULES_BY_KEY, slow_auth
from app.modules.detection.rules.auth_failures import FailedAuthParams
from app.modules.detection.rules.base import MAX_EVIDENCE, Detection, RuleSkipped, ScanProfile
from app.modules.events.schemas import Severity
from tests.unit.detection.helpers import T0, ev, evs
from tests.unit.detection.slow_helpers import (
    DAY,
    HOUR,
    NOW,
    background_successes,
    distributed,
    spaced,
    spray,
)

SLOW = "auth.slow_brute_force"
SPRAY = "auth.password_spray"
DIST = "auth.distributed_brute_force"


def run(key: str, events: list[Any], now: Any = NOW, **overrides: Any) -> list[Detection]:
    rule = RULES_BY_KEY[key]
    params = rule.default_params()
    if overrides:
        params = type(params).model_validate({**params.model_dump(), **overrides})
    return rule.evaluate(evs(events), params, now)


# --- registration and configuration ---------------------------------------------------------


@pytest.mark.parametrize("key", [SLOW, SPRAY, DIST])
def test_new_rules_are_registered_disabled_by_default_with_the_long_scan(key: str) -> None:
    rule = RULES_BY_KEY[key]
    assert rule in ALL_RULES
    assert rule.enabled_by_default is False
    assert rule.scan_profile is ScanProfile.AUTH_HORIZON
    assert rule.lookback(rule.default_params()) == timedelta(hours=24)


def test_original_rules_keep_defaults_and_scan_profile() -> None:
    originals = [
        r
        for r in ALL_RULES
        if r.key not in {SLOW, SPRAY, DIST}
        and not r.key.startswith(("web.", "ecommerce."))
        and not r.uses_geo
    ]
    assert len(originals) == 7
    assert all(r.enabled_by_default and r.scan_profile is ScanProfile.STANDARD for r in originals)


@pytest.mark.parametrize("key", [SLOW, SPRAY, DIST])
def test_horizon_bounds_one_hour_to_seven_days(key: str) -> None:
    rule = RULES_BY_KEY[key]
    base = rule.default_params().model_dump()
    assert rule.params_model.model_validate({**base, "horizon_seconds": 604_800})
    assert rule.params_model.model_validate({**base, "horizon_seconds": 3_600})
    for bad in (3_599, 604_801):
        with pytest.raises(ValidationError):
            rule.params_model.model_validate({**base, "horizon_seconds": bad})


def test_global_window_cap_of_original_rules_is_unchanged() -> None:
    policy = RULES_BY_KEY["auth.brute_force"].default_params().severity
    assert FailedAuthParams(window_seconds=86_400, severity=policy)
    with pytest.raises(ValidationError):
        FailedAuthParams(window_seconds=86_401, severity=policy)


def test_mitre_mappings() -> None:
    assert [m.technique_id for m in mitre_for(SLOW)] == ["T1110"]
    assert [m.technique_id for m in mitre_for(SPRAY)] == ["T1110.003"]
    assert [m.technique_id for m in mitre_for(DIST)] == ["T1110"]  # not T1110.004: no evidence


# --- auth.slow_brute_force ------------------------------------------------------------------


def test_slow_brute_force_positive_with_explanatory_details() -> None:
    [d] = run(SLOW, spaced(40, ip="203.0.113.9"))
    assert d.entity_key == "ip:203.0.113.9"
    assert d.severity is Severity.MEDIUM
    assert d.count == 40
    assert d.window == timedelta(hours=24)
    assert int(d.details["active_hours"]) >= 20
    assert d.details["failure_share"] == "1.00"
    assert "(>= 30)" in d.severity_reason


def test_slow_brute_force_threshold_boundaries() -> None:
    assert run(SLOW, spaced(29, ip="203.0.113.9")) == []
    assert len(run(SLOW, spaced(30, ip="203.0.113.9"))) == 1


def test_slow_brute_force_high_tier() -> None:
    [d] = run(SLOW, spaced(100, ip="203.0.113.9"))
    assert d.severity is Severity.HIGH


def test_single_burst_is_left_to_the_burst_rules() -> None:
    assert run(SLOW, spaced(60, ip="203.0.113.9", span=120)) == []


def test_burst_plus_a_little_background_is_still_a_burst() -> None:
    # 40 failures inside one 5-minute bucket and 30 spread out: 57% of failures in one bucket.
    events = [
        *spaced(30, ip="203.0.113.9"),
        *spaced(40, ip="203.0.113.9", span=150, start=5110),
    ]  # second group sits inside one 5-minute bucket
    assert run(SLOW, events) == []


def test_too_few_active_hours_is_not_slow() -> None:
    assert run(SLOW, spaced(40, ip="203.0.113.9", span=4 * HOUR)) == []


def test_busy_gateway_is_skipped_but_guard_is_tunable() -> None:
    events = [*spaced(40, ip="10.0.0.1"), *background_successes(700, ip="10.0.0.1")]
    assert run(SLOW, events) == []  # failures are ~5% of its authentications
    assert len(run(SLOW, events, min_failure_share=0.0)) == 1


def test_success_is_supporting_context_and_never_changes_severity() -> None:
    plain = run(SLOW, spaced(40, ip="203.0.113.9"))[0]
    with_success = run(
        SLOW, [*spaced(40, ip="203.0.113.9"), ev(DAY - 900, ip="203.0.113.9", outcome="success")]
    )[0]
    assert with_success.severity is plain.severity
    assert with_success.details["successes_from_ip"] == 1
    assert "not proof of compromise" in with_success.description
    assert with_success.evidence_event_ids[-1] not in plain.evidence_event_ids


def test_events_outside_the_horizon_are_ignored() -> None:
    old = spaced(40, ip="203.0.113.9", start=-3 * DAY, span=DAY)
    assert run(SLOW, old) == []


def test_slow_brute_force_seven_day_horizon_is_opt_in_and_works() -> None:
    week = [ev(i * 3 * HOUR + 60, ip="203.0.113.9", user="u") for i in range(56)]
    assert run(SLOW, week, now=T0 + timedelta(days=7)) == []  # default 24h horizon: ~8 events
    [d] = run(SLOW, week, now=T0 + timedelta(days=7), horizon_seconds=604_800)
    assert d.count == 56
    assert d.window == timedelta(days=7)


def test_results_depend_on_event_time_only() -> None:
    a = run(SLOW, spaced(40, ip="203.0.113.9"))[0]
    shift = timedelta(days=3)
    moved = [
        ev(e.timestamp + shift, ip="203.0.113.9", user="u") for e in spaced(40, ip="203.0.113.9")
    ]
    b = run(SLOW, moved, now=NOW + shift)[0]
    assert (a.count, a.severity, a.details) == (b.count, b.severity, b.details)
    assert b.first_seen - a.first_seen == shift


# --- auth.password_spray --------------------------------------------------------------------


def test_spray_positive_and_tiers() -> None:
    [d] = run(SPRAY, spray(12))
    assert d.severity is Severity.MEDIUM
    assert d.details["distinct_accounts"] == 12
    assert d.details["avg_failures_per_account"] == "2.00"
    assert d.details["accounts_capped"] == "no"
    assert run(SPRAY, spray(25))[0].severity is Severity.HIGH
    assert run(SPRAY, spray(60))[0].severity is Severity.CRITICAL


def test_spray_boundaries() -> None:
    assert run(SPRAY, spray(9, per_account=3)) == []  # 9 accounts < 10
    assert len(run(SPRAY, spray(10, per_account=2))) == 1
    assert run(SPRAY, spray(10, per_account=1)) == []  # only 10 failures < 15


def test_heavy_attempts_per_account_is_not_spraying() -> None:
    assert run(SPRAY, spray(12, per_account=10)) == []


def test_spray_ignores_events_without_an_account_name() -> None:
    assert run(SPRAY, [ev(60 + i * 100, ip="203.0.113.50", user=None) for i in range(60)]) == []


def test_spray_skips_shared_gateways() -> None:
    events = [*spray(15, ip="10.0.0.1"), *background_successes(800, ip="10.0.0.1")]
    assert run(SPRAY, events) == []


def test_spray_success_on_targeted_account_is_context_only() -> None:
    base = run(SPRAY, spray(12))[0]
    hit = run(
        SPRAY, [*spray(12), ev(DAY - 100, ip="203.0.113.50", user="acct3", outcome="success")]
    )[0]
    other = run(
        SPRAY, [*spray(12), ev(DAY - 100, ip="203.0.113.50", user="someone", outcome="success")]
    )[0]
    assert hit.severity is base.severity
    assert hit.details["successes_on_targeted_accounts"] == 1
    assert other.details["successes_on_targeted_accounts"] == 0


def test_spray_account_cap_is_reported_as_a_lower_bound() -> None:
    [d] = run(SPRAY, spray(slow_auth.MAX_SET + 50, per_account=1, span=20 * HOUR))
    assert d.details["accounts_capped"] == "yes"
    assert d.details["distinct_accounts"] == slow_auth.MAX_SET
    assert d.title.startswith("203.0.113.50")
    assert "at least" in d.title
    assert d.severity is Severity.CRITICAL


# --- auth.distributed_brute_force -----------------------------------------------------------


def test_distributed_positive_and_tiers() -> None:
    [d] = run(DIST, distributed(10))
    assert d.entity_key == "user:victim"
    assert d.severity is Severity.MEDIUM
    assert d.details["distinct_source_ips"] == 10
    assert run(DIST, distributed(20))[0].severity is Severity.HIGH
    assert run(DIST, distributed(50))[0].severity is Severity.CRITICAL


def test_distributed_boundaries() -> None:
    assert run(DIST, distributed(7, per_ip=4)) == []  # 7 IPs < 8
    assert len(run(DIST, distributed(8, per_ip=3))) == 1
    assert run(DIST, distributed(8, per_ip=2)) == []  # 16 failures < 20


def test_one_dominant_ip_is_not_distributed() -> None:
    events = [
        *distributed(9, per_ip=1),
        *[ev(100 + i, ip="203.0.113.9", user="victim") for i in range(15)],
    ]
    assert run(DIST, events) == []  # one IP made 15 of 24 failures


def test_shared_service_account_is_skipped() -> None:
    events = [*distributed(12, user="svc"), *background_successes(3000, user="svc")]
    assert run(DIST, events) == []


def test_distributed_success_from_failing_ip_is_context_only() -> None:
    base = run(DIST, distributed(10))[0]
    hit = run(
        DIST, [*distributed(10), ev(DAY - 100, ip="198.51.100.3", user="victim", outcome="success")]
    )[0]
    assert hit.severity is base.severity
    assert hit.details["successes_from_failing_ips"] == 1
    assert "not proof of compromise" in hit.description


def test_distributed_ignores_events_without_account_name() -> None:
    events = [ev(60 + i * 600, ip=f"198.51.100.{i % 10 + 1}", user=None) for i in range(30)]
    assert run(DIST, events) == []


# --- bounds, evidence and robustness --------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "events"),
    [
        (SLOW, spaced(500, ip="203.0.113.9")),
        (SPRAY, spray(300, per_account=2)),
        (DIST, distributed(100, per_ip=5)),
    ],
)
def test_evidence_is_capped(key: str, events: list[Any]) -> None:
    [d] = run(key, events)
    assert 0 < len(d.evidence_event_ids) <= MAX_EVIDENCE
    assert len(set(d.evidence_event_ids)) == len(d.evidence_event_ids)


def test_entity_cap_skips_evaluation_instead_of_alerting_on_partial_data(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(slow_auth, "MAX_ENTITIES", 5)
    many_ips = [
        ev(60 + i, ip=f"198.51.100.{i + 1}", user="u", outcome="failure") for i in range(20)
    ]
    for key in (SLOW, SPRAY):
        with pytest.raises(RuleSkipped, match="entity_cap_exceeded"):
            run(key, many_ips)
    many_users = [ev(60 + i, ip="203.0.113.9", user=f"x{i}", outcome="failure") for i in range(20)]
    with pytest.raises(RuleSkipped):
        run(DIST, many_users)


@pytest.mark.parametrize("key", [SLOW, SPRAY, DIST])
def test_deterministic(key: str) -> None:
    events = {SLOW: spaced(40, ip="203.0.113.9"), SPRAY: spray(12), DIST: distributed(10)}[key]
    assert run(key, events) == run(key, events)


@pytest.mark.parametrize("key", [SLOW, SPRAY, DIST])
def test_non_auth_and_unknown_outcomes_are_ignored(key: str) -> None:
    noise = [
        ev(60 + i, ip="203.0.113.9", user=f"u{i}", category="network", outcome="failure")
        for i in range(60)
    ]
    noise += [ev(70 + i, ip="203.0.113.9", user=f"u{i}", outcome="unknown") for i in range(60)]
    assert run(key, noise) == []


def test_200k_event_evaluation_is_linear_and_fast() -> None:
    import random

    rng = random.Random(5)  # noqa: S311 - deterministic simulation
    events = evs(
        [
            ev(
                rng.random() * (DAY - 60),
                ip=f"10.{(n := rng.randrange(30_000)) // 250 + 1}.{n % 250 + 1}.7",
                user=f"user{rng.randrange(3000)}",
                outcome=rng.choice(["success"] * 19 + ["failure"]),
            )
            for _ in range(200_000)
        ]
    )
    start = time.perf_counter()
    for key in (SLOW, SPRAY, DIST):
        RULES_BY_KEY[key].evaluate(events, RULES_BY_KEY[key].default_params(), NOW)
    assert time.perf_counter() - start < 30  # generous: guards against quadratic behaviour
