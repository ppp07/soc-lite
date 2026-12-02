"""Labelled synthetic attack evaluation: structure, labelling, determinism (no accuracy claim)."""

import json
from typing import Any

import pytest

from app.modules.detection import attack_eval as ae

SEED = (11,)


@pytest.fixture(scope="module")
def report() -> dict[str, Any]:
    return ae.run_evaluation(SEED)  # one run shared by the tests below (about 9s)


def test_evaluation_is_labelled_synthetic_and_deterministic(report: dict[str, Any]) -> None:
    a, b = report, ae.run_evaluation(SEED)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    assert a["data_kind"] == "synthetic_attacks"
    assert "SYNTHETIC" in a["notice"]
    assert "never tuned" in a["protocol"]["rule_params"]


def test_every_scenario_is_reported_with_its_expectation(report: dict[str, Any]) -> None:
    assert set(report["scenarios"]) == {s.name for s in ae.SCENARIOS}
    for s in ae.SCENARIOS:
        row = report["scenarios"][s.name]
        assert row["expected_miss"] is s.expected_miss
        assert row["attackers"] == ae.ATTACKERS_PER_SCENARIO
        assert row["recall_expected_ci_95"] is not None
    # Designed limits stay misses: they must be reported, not tuned away.
    for name in ("very_slow_one_per_hour", "distributed_small", "spray_behind_busy_gateway"):
        assert report["scenarios"][name]["recall_expected_new_rule"] == 0.0


def test_original_rules_miss_slow_scenarios_and_benign_stays_quiet(report: dict[str, Any]) -> None:
    assert report["scenarios"]["slow_brute_force"]["detected_by_original_rules"] == 0
    assert report["new_rule_alerts_on_benign"] == []


def test_wilson_interval_bounds() -> None:
    assert ae.wilson(0, 0) is None
    low, high = ae.wilson(8, 8) or (0, 0)
    assert 0.6 < low < high <= 1.0
