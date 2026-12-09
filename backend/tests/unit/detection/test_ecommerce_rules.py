# ruff: noqa: E501  (event tables are kept one event per line for review)
"""E-commerce rules (Day 24): thresholds, boundaries, severity, windows, account isolation, evidence.

Events are synthetic and carry only what APORIA sends: a pseudonymous ``acct-`` handle in
``metadata.username``, a fixed action and (for some) a machine ``reason``. No email, no free text.
"""

from datetime import timedelta
from typing import Any

import pytest

from app.modules.detection.normalization import NormalizedEvent, normalize_event
from app.modules.detection.rules import ALL_RULES, RULES_BY_KEY
from app.modules.detection.rules.base import MAX_EVIDENCE, Detection
from app.modules.events.schemas import Severity
from tests.unit.detection.helpers import T0, doc, ev, evs

NOW = T0 + timedelta(hours=2)
ALICE = "acct-0123456789abcdef"
BOB = "acct-fedcba9876543210"
IP_A, IP_B = "203.0.113.20", "203.0.113.21"

# key, action, category, outcome, window, tiers [(count, severity)], event severity
SPECS = [
    ("ecommerce.checkout_failure_burst", "checkout_failed", "other", "failure", 600,
     [(3, Severity.LOW), (6, Severity.MEDIUM), (12, Severity.HIGH)]),
    ("ecommerce.checkout_flagged", "checkout_flagged", "other", "unknown", 1800,
     [(1, Severity.MEDIUM), (3, Severity.HIGH)]),
    ("ecommerce.inventory_manipulation", "inventory_manipulation_attempt", "other", "failure", 600,
     [(2, Severity.LOW), (5, Severity.MEDIUM), (15, Severity.HIGH)]),
    ("ecommerce.order_transition_abuse", "order_transition_rejected", "other", "failure", 600,
     [(3, Severity.LOW), (6, Severity.MEDIUM), (15, Severity.HIGH)]),
    ("ecommerce.admin_access_abuse", "admin_access_denied", "web", "failure", 600,
     [(3, Severity.MEDIUM), (10, Severity.HIGH)]),
    ("ecommerce.resource_access_probing", "customer_resource_access_denied", "web", "failure", 600,
     [(3, Severity.MEDIUM), (10, Severity.HIGH)]),
    ("ecommerce.auth_rate_limit_abuse", "auth_rate_limited", "web", "failure", 600,
     [(3, Severity.LOW), (10, Severity.MEDIUM), (30, Severity.HIGH)]),
]  # fmt: skip
BY_KEY = {s[0]: s for s in SPECS}
EACH = pytest.mark.parametrize("spec", SPECS, ids=lambda s: s[0])


def make(spec: tuple[Any, ...], n: int, *, user: str | None = ALICE, ip: str = IP_A,
         start: float = 0, step: float = 5, **kw: Any) -> list[NormalizedEvent]:  # fmt: skip
    _, action, category, outcome, _, _ = spec
    kw.setdefault("app", "aporia-web")
    return [ev(start + i * step, category=category, action=action, outcome=outcome, user=user, ip=ip, **kw)
            for i in range(n)]  # fmt: skip


def run(key: str, events: list[NormalizedEvent], **overrides: Any) -> list[Detection]:
    rule = RULES_BY_KEY[key]
    params = rule.default_params()
    if overrides:
        params = type(params).model_validate({**params.model_dump(), **overrides})
    return rule.evaluate(evs(events), params, NOW)


def test_all_rules_are_registered_once_and_additive() -> None:
    keys = [r.key for r in ALL_RULES]
    assert len(keys) == len(set(keys))
    assert {s[0] for s in SPECS} <= set(keys)
    # The 15 original rules are untouched (same keys, same defaults).
    originals = [k for k in keys if not k.startswith("ecommerce.")]
    assert len(originals) == 15


@EACH
def test_below_threshold_is_quiet_and_exact_threshold_fires(spec: tuple[Any, ...]) -> None:
    key, *_ = spec
    first = spec[5][0]
    assert run(key, make(spec, first[0] - 1)) == [] if first[0] > 1 else True
    [d] = run(key, make(spec, first[0]))
    assert d.severity is first[1]
    assert d.count == first[0]
    assert d.rule_key == key


@EACH
def test_every_severity_tier_boundary(spec: tuple[Any, ...]) -> None:
    key, *_ = spec
    tiers = spec[5]
    for i, (count, severity) in enumerate(tiers):
        [d] = run(key, make(spec, count, step=1))
        assert d.severity is severity, (key, count)
        if i > 0:  # one below the tier keeps the previous severity
            [prev] = run(key, make(spec, count - 1, step=1))
            assert prev.severity is tiers[i - 1][1], (key, count - 1)


@EACH
def test_account_correlation_and_no_cross_account_contamination(spec: tuple[Any, ...]) -> None:
    key, *_ = spec
    n = spec[5][0][0]
    # Two accounts each one event short of the threshold: together they are 2n-2 events but nobody alerts.
    if n > 1:
        mixed = make(spec, n - 1, user=ALICE) + make(spec, n - 1, user=BOB, start=1)
        assert run(key, mixed) == []
    # Two accounts each at the threshold: exactly two detections, one per account, evidence never shared.
    both = make(spec, n, user=ALICE) + make(spec, n, user=BOB, start=1)
    found = run(key, both)
    assert sorted(d.entity_key for d in found) == [f"acct:{ALICE}", f"acct:{BOB}"]
    for d in found:
        assert len(d.users) == 1
        assert d.users[0] in (ALICE, BOB)
    assert not set(found[0].evidence_event_ids) & set(found[1].evidence_event_ids)


@EACH
def test_one_account_across_many_addresses_still_correlates(spec: tuple[Any, ...]) -> None:
    key, *_ = spec
    n = spec[5][0][0]
    events = [e for i in range(n) for e in make(spec, 1, ip=f"198.51.100.{i + 1}", start=i * 5)]
    [d] = run(key, events)
    assert d.users == (ALICE,)
    assert d.details["distinct_ips"] == n
    assert len(d.ips) == min(n, 20)


@EACH
def test_events_without_an_account_fall_back_to_the_source_address(spec: tuple[Any, ...]) -> None:
    key, *_ = spec
    n = spec[5][0][0]
    [d] = run(key, make(spec, n, user=None, ip=IP_B))
    assert d.entity_key == f"ip:{IP_B}"
    assert d.users == ()
    assert d.details["subject"] == "ip"
    other = make(spec, n, user=None, ip=IP_A)
    assert len(run(key, make(spec, n, user=None, ip=IP_B) + other)) == 2


@EACH
def test_window_behaviour(spec: tuple[Any, ...]) -> None:
    key, _, _, _, window, tiers = spec
    n = tiers[0][0]
    if n == 1:  # a single event is a detection: the window only separates episodes
        two = make(spec, 1) + make(spec, 1, start=window + 1)
        assert len(run(key, two)) == 2
        assert len(run(key, make(spec, 1) + make(spec, 1, start=window))) == 1  # same episode
        return
    inside = make(spec, n, step=window / (n - 1))  # first to last exactly == window
    assert len(run(key, inside)) == 1
    outside = make(spec, n, step=(window + 1) / (n - 1))
    assert run(key, outside) == []
    # Two bursts separated by more than the window are two detections, not one.
    gap = make(spec, n, start=0, step=1) + make(spec, n, start=window * 3, step=1)
    assert len(run(key, gap)) == 2


@EACH
def test_evidence_is_the_matching_events_only(spec: tuple[Any, ...]) -> None:
    key, *_ = spec
    n = spec[5][0][0]
    hits = make(spec, n)
    noise = [ev(1, category="web", action="http_request", user=ALICE, outcome="success"),
             ev(2, category="authentication", action="login", user=ALICE, outcome="success")]  # fmt: skip
    [d] = run(key, hits + noise)
    assert set(d.evidence_event_ids) == {e.id for e in hits}
    assert d.first_seen == min(e.timestamp for e in hits)
    assert d.last_seen == max(e.timestamp for e in hits)
    assert ALICE in d.title or ALICE in d.description or key == "ecommerce.checkout_flagged"


@EACH
def test_wrong_action_or_other_actions_never_match(spec: tuple[Any, ...]) -> None:
    key, action, category, outcome, _, tiers = spec
    n = tiers[-1][0]
    others = [
        ev(i, category=category, action=f"{action}_x", outcome=outcome, user=ALICE)
        for i in range(n)
    ]
    assert run(key, others) == []  # exact action match only, no substring matching


def test_evidence_is_capped_and_count_is_true() -> None:
    spec = BY_KEY["ecommerce.auth_rate_limit_abuse"]
    [d] = run(spec[0], make(spec, 250, user=None, step=0.1))
    assert d.count == 250
    assert d.severity is Severity.HIGH
    assert len(d.evidence_event_ids) == MAX_EVIDENCE


def test_params_are_overridable_and_validated() -> None:
    spec = BY_KEY["ecommerce.checkout_failure_burst"]
    assert len(run(spec[0], make(spec, 3, step=400), window_seconds=1000)) == 1  # 800 s span
    assert run(spec[0], make(spec, 3, step=400)) == []  # outside the default 600 s
    rule = RULES_BY_KEY[spec[0]]
    with pytest.raises(ValueError, match="window_seconds"):
        type(rule.default_params()).model_validate(
            {"window_seconds": 5, "severity": rule.default_params().severity}
        )


def test_checkout_flag_for_repeated_failures_is_not_reported_twice() -> None:
    spec = BY_KEY["ecommerce.checkout_flagged"]
    repeated = make(spec, 5, meta={"reason": "repeated_failures"})
    assert (
        run(spec[0], repeated) == []
    )  # the failures themselves are ecommerce.checkout_failure_burst
    fresh = make(spec, 1, meta={"reason": "new_account_high_value"})
    [d] = run(spec[0], fresh)
    assert d.severity is Severity.MEDIUM
    # An event with no reason at all is still a flag.
    assert len(run(spec[0], make(spec, 1))) == 1
    mixed = make(spec, 4, meta={"reason": "repeated_failures"}) + make(
        spec, 1, start=30, meta={"reason": "new_account_high_value"}
    )
    [only] = run(spec[0], mixed)
    assert only.count == 1


def test_the_same_checkout_episode_alerts_once_per_rule() -> None:
    failed = BY_KEY["ecommerce.checkout_failure_burst"]
    flagged = BY_KEY["ecommerce.checkout_flagged"]
    episode = make(failed, 4) + make(flagged, 2, start=20, meta={"reason": "repeated_failures"})
    assert [d.rule_key for d in run(failed[0], episode)] == [failed[0]]
    assert run(flagged[0], episode) == []


# --- legitimate behaviour ----------------------------------------------------------------------


def test_ordinary_account_activity_raises_nothing() -> None:
    ordinary = [
        ev(0, category="authentication", action="login", outcome="success", user=ALICE),
        ev(5, category="authentication", action="login", outcome="failure", user=ALICE),  # one typo
        ev(60, category="other", action="account_registered", outcome="success", user=BOB),
        ev(90, category="other", action="email_verified", outcome="success", user=BOB),
        ev(120, category="other", action="checkout_failed", outcome="failure", user=ALICE),  # price moved
        ev(180, category="system", action="admin_action", outcome="success", user=ALICE),
        ev(200, category="web", action="admin_access_denied", outcome="failure", user=BOB),  # one refusal
        ev(210, category="web", action="customer_resource_access_denied", outcome="failure", user=BOB),
        ev(220, category="web", action="auth_rate_limited", outcome="failure", user=None),
        ev(230, category="other", action="order_transition_rejected", outcome="failure", user=ALICE),
        ev(240, category="other", action="inventory_manipulation_attempt", outcome="failure", user=BOB),
        ev(250, category="system", action="integration_check", outcome="success", user=None),
    ]  # fmt: skip
    for rule in ALL_RULES:
        if rule.key.startswith("ecommerce."):
            assert rule.evaluate(evs(ordinary), rule.default_params(), NOW) == [], rule.key


def test_checkout_failure_followed_by_recovery_is_still_counted_but_stays_low() -> None:
    spec = BY_KEY["ecommerce.checkout_failure_burst"]
    recovery = ev(200, category="other", action="checkout_placed", outcome="success", user=ALICE)
    # Three failures in ten minutes are reportable; a later success does not erase them.
    [d] = run(spec[0], [*make(spec, 3, step=30), recovery])
    assert d.severity is Severity.LOW  # LOW alerts never open an incident on their own


def test_detections_contain_no_personal_data() -> None:
    spec = BY_KEY["ecommerce.admin_access_abuse"]
    [d] = run(spec[0], make(spec, 3))
    text = f"{d.title} {d.description} {d.severity_reason} {d.details}"
    assert "@" not in text
    assert ALICE in d.users


# --- normalization ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [("repeated_failures", "repeated_failures"), ("a1_b2", "a1_b2"), ("Upper", None), ("has space", None),
     ("x" * 41, None), ("", None), (7, None), ("semi;colon", None), ("ünï", None)],
)  # fmt: skip
def test_reason_is_normalized_strictly(value: object, expected: str | None) -> None:
    event = normalize_event(doc(0, meta={"reason": value}))
    assert event is not None
    assert event.reason == expected


def test_reason_is_absent_without_metadata() -> None:
    event = normalize_event(doc(0))
    assert event is not None
    assert event.reason is None
