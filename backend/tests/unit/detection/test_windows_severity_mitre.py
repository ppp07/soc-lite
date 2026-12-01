import re
from datetime import timedelta

import pytest
from pydantic import ValidationError

from app.modules.detection.mitre import ATTACK_VERSION, MAPPINGS, UNMAPPED, mitre_for
from app.modules.detection.rules import ALL_RULES
from app.modules.detection.severity import SeverityPolicy, SeverityTier, policy
from app.modules.detection.windows import bucket_start, find_bursts
from app.modules.events.schemas import Severity
from tests.unit.detection.helpers import T0


def times(*seconds: float) -> list:  # type: ignore[type-arg]
    return [T0 + timedelta(seconds=s) for s in seconds]


W = timedelta(seconds=10)


def test_burst_requires_threshold_within_window() -> None:
    assert find_bursts(times(0, 3, 6), W, 3)[0].count == 3
    assert find_bursts(times(0, 5, 11), W, 3) == []  # 11s span > window
    assert find_bursts([], W, 1) == []


def test_burst_absorbs_continuation_and_splits_on_silence() -> None:
    bursts = find_bursts(times(0, 1, 2, 9, 17, 100, 101, 102), W, 3)
    assert [(b.start, b.stop) for b in bursts] == [(0, 5), (5, 8)]


def test_burst_boundary_is_inclusive() -> None:
    assert len(find_bursts(times(0, 5, 10), W, 3)) == 1


def test_bucket_start_aligns_to_epoch() -> None:
    start = bucket_start(T0 + timedelta(seconds=37), timedelta(seconds=300))
    assert int(start.timestamp()) % 300 == 0
    assert start <= T0 + timedelta(seconds=37) < start + timedelta(seconds=300)


def test_severity_policy_classifies_and_explains() -> None:
    p = policy((5, Severity.LOW), (10, Severity.MEDIUM), (50, Severity.CRITICAL))
    assert p.classify(4) is None
    low = p.classify(5)
    assert low is not None
    assert low[0] is Severity.LOW
    sev, why = p.classify(49, noun="things") or (None, "")
    assert sev is Severity.MEDIUM
    assert "49 things" in why
    assert ">= 10" in why
    assert (p.classify(10_000) or (None,))[0] is Severity.CRITICAL


def test_severity_policy_validation() -> None:
    with pytest.raises(ValidationError):
        SeverityPolicy(tiers=())
    with pytest.raises(ValidationError):  # count not increasing
        policy((5, Severity.LOW), (5, Severity.HIGH))
    with pytest.raises(ValidationError):  # severity not increasing
        policy((5, Severity.HIGH), (9, Severity.LOW))
    with pytest.raises(ValidationError):
        SeverityTier(min_count=0, severity=Severity.LOW)


def test_every_rule_is_mapped_or_explicitly_unmapped() -> None:
    keys = {r.key for r in ALL_RULES}
    assert len(keys) == len(ALL_RULES)
    # ml.anomaly is raised by the ML scorer, not by an engine rule, but is documented here too.
    assert (set(MAPPINGS) | set(UNMAPPED)) - {"ml.anomaly"} == keys
    assert "ml.anomaly" in UNMAPPED
    assert not set(MAPPINGS) & set(UNMAPPED)
    assert all(reason.strip() for reason in UNMAPPED.values())


def test_mapping_ids_are_well_formed() -> None:
    assert re.fullmatch(r"\d+\.\d+", ATTACK_VERSION)
    for mappings in MAPPINGS.values():
        for m in mappings:
            assert re.fullmatch(r"TA\d{4}", m.tactic_id)
            assert re.fullmatch(r"T\d{4}(\.\d{3})?", m.technique_id)
            assert m.explanation.strip()
    assert mitre_for("events.high_volume") == ()


def test_known_mappings_match_verified_attack_ids() -> None:
    brute = mitre_for("auth.brute_force")[0]
    assert (brute.tactic_id, brute.technique_id) == ("TA0006", "T1110")
    ids = {(m.tactic_id, m.technique_id) for m in mitre_for("auth.success_after_failures")}
    assert ids == {("TA0006", "T1110"), ("TA0001", "T1078")}
