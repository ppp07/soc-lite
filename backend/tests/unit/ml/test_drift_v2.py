"""Stage 4 of ML evaluation v2: drift signals (pure) and their evaluation (all SYNTHETIC).

Known-answer tests for each signal, independence of the signals (no combined score), the
no-retraining/no-production guarantees, and a small end-to-end evaluation.
"""

import ast
import json
import re
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from app.modules.ml import drift_v2 as dr
from app.modules.ml import model as ml_model
from app.modules.ml import synthetic_v2 as sv
from app.modules.ml.features import FEATURE_NAMES

RNG = np.random.default_rng(0)


# --- the four signals, known answers ---


def test_psi_is_zero_for_identical_samples_and_grows_with_the_shift() -> None:
    base = RNG.normal(0, 1, 5000)
    assert dr.psi(base, base) == pytest.approx(0.0, abs=1e-12)
    same_dist = dr.psi(base, RNG.normal(0, 1, 5000))
    small, large = dr.psi(base, RNG.normal(0.3, 1, 5000)), dr.psi(base, RNG.normal(2.0, 1, 5000))
    assert same_dist < 0.05 < small < large
    assert large > 1.0


def test_psi_matches_the_formula_on_a_hand_worked_example() -> None:
    base = np.array([0.0, 0.0, 1.0, 1.0])
    recent = np.array([0.0, 1.0, 1.0, 1.0])
    edges = np.array([0.5])  # two bins: <= 0.5 and > 0.5
    b, r = np.array([0.5, 0.5]), np.array([0.25, 0.75])
    expected = float(np.sum((r - b) * np.log(r / b)))
    assert dr.psi(base, recent, edges) == pytest.approx(expected)


def test_a_constant_training_feature_still_registers_a_change() -> None:
    constant = np.zeros(500)
    assert dr.psi(constant, np.zeros(100)) == pytest.approx(0.0)
    assert dr.psi(constant, np.ones(100)) > 5.0  # the model cannot use it, but PSI can see it


def test_quantile_edges_are_unique_and_never_empty() -> None:
    assert len(dr.quantile_edges(np.zeros(50))) == 1
    edges = dr.quantile_edges(RNG.normal(0, 1, 1000))
    assert list(edges) == sorted(set(edges))
    assert len(edges) == dr.BINS - 1


def test_ks_known_answers() -> None:
    a = np.arange(100, dtype=float)
    assert dr.ks_statistic(a, a) == 0.0
    assert dr.ks_statistic(a, a + 1000) == 1.0
    assert dr.ks_statistic(a, a + 50) == pytest.approx(0.5)


def test_flag_rate_reports_counts_ratio_and_an_interval() -> None:
    scores = np.concatenate([np.zeros(180), np.ones(20)])  # 20 of 200 flagged
    out = dr.flag_rate(scores, 0.5, expected=0.01)
    assert (out["flagged"], out["n_recent"]) == (20, 200)
    assert out["observed"] == 0.1
    assert out["ratio"] == 10.0
    low, high = out["observed_ci_95"]
    assert low < 0.1 < high
    empty = dr.flag_rate(np.array([]), 0.5)
    assert empty["ratio"] is None  # undefined is null, never 0


def test_robust_shift_is_in_units_of_the_models_own_scale() -> None:
    baseline = ml_model.Baseline(tuple([1.0] * 10), tuple([2.0] * 10))
    recent = np.full((50, 10), 5.0)
    shifts = dr.robust_shifts(baseline, recent)
    assert set(shifts) == set(FEATURE_NAMES)
    assert all(v == pytest.approx(2.0) for v in shifts.values())  # (5 - 1) / 2


# --- alarm levels ---


def test_levels_are_percentiles_of_the_no_shift_data_and_judge_each_signal_alone() -> None:
    replicates = [{"a": float(i), "b": float(100 - i)} for i in range(100)]
    levels = dr.calibrate(replicates)
    assert levels.watch["a"] == pytest.approx(np.percentile(range(100), 95))
    assert levels.investigate["b"] == pytest.approx(np.percentile(range(100, 0, -1), 99))
    assert levels.status("a", 99.5) == "investigate"
    assert levels.status("a", 96.0) == "watch"
    assert levels.status("a", 10.0) == "none"
    assert levels.statuses({"a": 99.5, "b": 1.0}) == {"a": "investigate", "b": "none"}


def test_a_signal_that_is_constant_without_drift_never_alarms_on_quiet_days() -> None:
    quiet = [{"flat": 0.0, "noisy": float(i)} for i in range(100)]
    levels = dr.calibrate(quiet)
    assert levels.watch["flat"] == levels.investigate["flat"] == 0.0
    assert levels.status("flat", 0.0) == "none"  # equal to the level is not an exceedance
    assert levels.status("flat", 0.001) == "investigate"  # any real change is
    rates = dr.alarm_rates(quiet, levels)
    assert rates["flat"] == {"watch_or_higher": 0.0, "investigate": 0.0}
    noisy = rates["noisy"]
    assert noisy["investigate"] is not None
    assert noisy["watch_or_higher"] is not None
    assert noisy["investigate"] <= 0.01  # strictly above the 99th percentile
    assert noisy["watch_or_higher"] <= 0.05


def test_alarm_rates_are_reported_per_signal_never_merged() -> None:
    levels = dr.calibrate([{"a": float(i), "b": float(i)} for i in range(100)])
    runs = [{"a": 99.9, "b": 0.0}, {"a": 0.0, "b": 0.0}]
    rates = dr.alarm_rates(runs, levels)
    assert set(rates) == {"a", "b"}
    assert rates["a"] == {"watch_or_higher": 0.5, "investigate": 0.5}
    assert rates["b"] == {"watch_or_higher": 0.0, "investigate": 0.0}


# --- on simulated data ---


@pytest.fixture(scope="module")
def ctx() -> dr.DriftContext:
    return dr.context_for(4001)


def test_the_measurement_carries_sample_sizes_and_every_signal(ctx: dr.DriftContext) -> None:
    from app.modules.ml import stability_v2 as st

    m = dr.measure_set(ctx, st.eval_set(4001, (), role="quiet0"))
    assert m["n_baseline_windows"] > 1500
    assert m["n_recent_windows"] > 1500
    assert set(m["psi"]) == set(FEATURE_NAMES)
    assert m["psi"]["high_severity_ratio"]["model_can_use_this_feature"] is False
    assert m["psi"]["event_count"]["model_can_use_this_feature"] is True
    assert m["ks"]["n_baseline"] == m["n_baseline_windows"]
    assert set(m["robust_median_shift"]) == set(FEATURE_NAMES)
    assert 0.3 < m["flag_rate"]["ratio"] < 3.0  # about the 1% the threshold promises
    assert not [k for k in m if "score" in k and k != "n_recent_windows"]  # no combined score


def test_no_shift_is_quiet_and_a_failure_rate_shift_is_seen_by_several_signals(
    ctx: dr.DriftContext,
) -> None:
    from app.modules.ml import stability_v2 as st

    quiet = dr.flat_signals(dr.measure_set(ctx, st.eval_set(4001, (), role="quiet0")))
    shifted = dr.flat_signals(
        dr.measure_set(ctx, st.eval_set(4001, (), shift=sv.Shift(fail_scale=5.0), role="s"))
    )
    assert shifted["psi:failure_ratio"] > 10 * max(quiet["psi:failure_ratio"], 0.01)
    assert shifted["flag_rate_ratio"] > 3 * max(quiet["flag_rate_ratio"], 0.5)
    assert shifted["robust:failure_ratio"] > quiet["robust:failure_ratio"]


def test_attacks_move_the_signals_too_so_drift_is_not_malice_detection(
    ctx: dr.DriftContext,
) -> None:
    from app.modules.ml import stability_v2 as st

    plan = tuple(sv.AttackPlan(p.family, p.level, 3) for p in dr.SCENARIO_PLAN)
    quiet = dr.flat_signals(dr.measure_set(ctx, st.eval_set(4001, (), role="quiet0")))
    attacked = dr.flat_signals(dr.measure_set(ctx, st.eval_set(4001, plan, role="a")))
    assert attacked["flag_rate_ratio"] > 2 * quiet["flag_rate_ratio"]


def test_scenarios_name_what_each_change_really_is() -> None:
    kinds = {name: spec["kind"] for name, spec in dr.scenarios().items()}
    assert set(kinds.values()) == {
        "benign behaviour shift",
        "benign fleet event",
        "malicious activity (no baseline change)",
    }
    assert sum(k == "benign behaviour shift" for k in kinds.values()) == 12


def test_a_small_end_to_end_run_has_every_section_and_is_labelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(dr, "REPLICATES", 2)
    monkeypatch.setattr(dr, "GRADUAL_DAYS", 3)
    monkeypatch.setattr(dr, "GROWTH", (0.2,))
    report = dr.run_drift((3001, 3002, 3003), (4001, 4002), (4001,))
    assert report["data_kind"] == "synthetic_v2_drift"
    assert "SYNTHETIC" in report["notice"]
    assert any("retrain" in s for s in report["what_these_signals_are_not"])
    assert set(report["alarm_levels"]["watch"]) >= {"ks", "flag_rate_ratio", "psi:event_count"}
    fa = report["false_alarms_without_drift"]
    assert fa["seeds"] == [4001, 4002]
    assert "any_psi_feature_alarmed_watch_or_higher" in fa
    det = report["detection_by_scenario"]
    one = next(iter(det.values()))
    assert {"kind", "alarm_rates", "true_false_positive_rate_on_benign_windows"} <= set(one)
    g = report["gradual_drift"]["growth_per_day"]["+20% volume per day"]
    assert len(g["false_positive_rate_by_day"]) == 3
    assert "first_day_at_investigate" in g
    assert not [k for k in _keys(report) if "accuracy" in k.lower()]
    json.loads(dr.render(report))


def _keys(node: Any) -> list[str]:
    if isinstance(node, dict):
        return [str(k) for k in node] + [x for v in node.values() for x in _keys(v)]
    if isinstance(node, list):
        return [x for v in node for x in _keys(v)]
    return []


# --- isolation ---


def test_drift_measurement_cannot_retrain_change_a_threshold_or_reach_production() -> None:
    source = Path(dr.__file__).read_text()
    imported: set[str] = set()
    plain: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module:
            imported.update(f"{node.module}.{a.name}" for a in node.names)
            plain.add(node.module)
        elif isinstance(node, ast.Import):
            plain.update(a.name for a in node.names)
    assert {m for m in imported if m.startswith("app.")} == {
        "app.modules.ml.evaluation_v2",
        "app.modules.ml.model",
        "app.modules.ml.stability_v2",
        "app.modules.ml.synthetic_v2",
        "app.modules.ml.evaluation.wilson_interval",
        "app.modules.ml.features.FEATURE_NAMES",
    }
    assert not plain & {"pymongo", "socket", "http", "urllib", "httpx", "requests", "subprocess"}
    for forbidden in (
        "ModelStore", "train_synthetic", "train_from_stored", "MlRepository", "get_settings",
    ):  # fmt: skip
        assert forbidden not in source
    # The only model use is reading the fitted baseline and scoring: nothing writes a threshold.
    assert set(re.findall(r"ml_model\.(\w+)", source)) == {
        "Baseline", "FittedModel", "DEFAULT_THRESHOLD_QUANTILE", "score",
    }  # fmt: skip
    assert ".threshold =" not in source
    # A model is fitted in exactly one place, to create the baseline being compared with; no
    # signal ever feeds back into fitting.
    assert "ml_model.train" not in source
    assert len(re.findall(r"st\.fit_matrix\(", source)) == 1
    assert "def context_for" in source.split("st.fit_matrix(")[0].rsplit("\n\n\n", 1)[-1]
