"""ML evaluation tests: protocol integrity and sanity bounds on SYNTHETIC data.

The bounds are deliberately loose regression guards ("the model still separates the simulated
patterns"); they are not accuracy claims for real traffic.
"""

import json
import os
import subprocess
import sys
from datetime import timedelta
from typing import Any

import pytest

from app.modules.ml import model as ml_model
from app.modules.ml.evaluation import (
    EvaluationSetup,
    classification_metrics,
    run_synthetic_evaluation,
    seed_sweep,
    wilson_interval,
)
from app.modules.ml.synthetic import SCENARIOS, generate
from tests.unit.ml.helpers import T0, WINDOW


@pytest.fixture(scope="module")
def report() -> dict[str, Any]:
    return run_synthetic_evaluation()[1]


def test_report_is_labelled_synthetic_and_says_what_that_means(report: dict[str, Any]) -> None:
    assert report["data_kind"] == "synthetic"
    assert "SIMULATED" in report["notice"]
    assert "not evidence of detection accuracy on real traffic" in report["notice"]


def test_training_and_evaluation_entities_and_periods_are_disjoint() -> None:
    train = generate(
        seed=1, start=T0, windows=4, window=WINDOW, benign_entities=5, ip_prefix="10.1.0"
    )
    evaluation = generate(
        seed=2, start=T0 + 4 * WINDOW, windows=4, window=WINDOW, benign_entities=5,
        ip_prefix="10.2.0", attack_scenarios=SCENARIOS, attacks_per_scenario=2,
        compromised_windows=2,
    )  # fmt: skip
    assert not train.entities & evaluation.entities
    assert train.events[-1].timestamp < evaluation.events[0].timestamp


def test_the_generator_refuses_an_unaligned_start() -> None:
    with pytest.raises(ValueError, match="aligned"):
        generate(
            seed=1, start=T0 + timedelta(seconds=7), windows=1, window=WINDOW,
            benign_entities=1, ip_prefix="10.1.0",
        )  # fmt: skip


def test_the_threshold_comes_from_training_data_not_evaluation(report: dict[str, Any]) -> None:
    assert "training scores" in report["protocol"]["threshold"]
    assert report["protocol"]["split"].startswith("disjoint entities")


def test_metrics_are_reported_with_imbalance_in_view(report: dict[str, Any]) -> None:
    m = report["metrics"]
    assert 0 < m["prevalence"] < 0.1  # attacks are rare, as in real data
    for key in ("precision", "recall", "false_positive_rate", "f1", "roc_auc", "average_precision"):
        assert m[key] is not None
    assert "accuracy" not in m  # misleading under imbalance
    projected = m["projected_precision_by_prevalence"]
    assert projected["0.001"] < projected["0.01"] < projected[str(m["prevalence"])]


def test_synthetic_attacks_are_separated_better_than_chance(report: dict[str, Any]) -> None:
    m = report["metrics"]
    assert m["roc_auc"] > 0.9
    assert m["false_positive_rate"] < 0.05
    assert m["recall"] > 0.7


def test_the_subtle_scenario_is_reported_per_scenario_and_not_hidden(
    report: dict[str, Any],
) -> None:
    assert set(report["per_scenario"]) == set(SCENARIOS)
    for stats in report["per_scenario"].values():
        assert stats["detected"] <= stats["scored"] <= stats["injected"]
    scenarios = report["per_scenario"]
    # The deliberately subtle scenario is never easier than the blatant one.
    assert (
        scenarios["low_and_slow"]["recall_of_injected"]
        <= scenarios["brute_force"]["recall_of_injected"]
    )


def test_evaluation_is_reproducible() -> None:
    small = EvaluationSetup(train_windows=48, eval_windows=24, n_estimators=50)
    a = run_synthetic_evaluation(small)[1]["metrics"]
    b = run_synthetic_evaluation(small)[1]["metrics"]
    assert a == b


def test_too_little_training_data_is_refused() -> None:
    with pytest.raises(ml_model.InsufficientTrainingDataError):
        run_synthetic_evaluation(EvaluationSetup(train_windows=3, train_entities=2))


class TestClassificationMetrics:
    def test_exact_counts(self) -> None:
        m = classification_metrics([0.9, 0.8, 0.2, 0.1], [True, False, True, False], 0.5)
        assert (m["true_positives"], m["false_positives"]) == (1, 1)
        assert (m["false_negatives"], m["true_negatives"]) == (1, 1)
        assert m["precision"] == m["recall"] == m["false_positive_rate"] == 0.5

    def test_no_attacks_means_recall_and_ranking_metrics_are_unavailable(self) -> None:
        m = classification_metrics([0.9, 0.1], [False, False], 0.5)
        assert m["recall"] is None
        assert m["roc_auc"] is None
        assert m["average_precision"] is None
        assert m["false_positive_rate"] == 0.5

    def test_nothing_flagged_means_precision_is_unavailable_not_zero(self) -> None:
        m = classification_metrics([0.1, 0.2], [True, False], 0.5)
        assert m["precision"] is None
        assert m["recall"] == 0.0

    def test_empty_input_does_not_raise(self) -> None:
        m = classification_metrics([], [], 0.5)
        assert m["windows"] == 0
        assert m["precision"] is None


class TestMethodology:
    def test_the_threshold_cannot_depend_on_the_evaluation_data(self) -> None:
        """Same training setup, completely different evaluation sets: identical threshold."""
        light = EvaluationSetup(
            train_windows=48,
            n_estimators=50,
            eval_windows=12,
            attacks_per_scenario=1,
            compromised_windows=1,
        )
        heavy = EvaluationSetup(
            train_windows=48,
            n_estimators=50,
            eval_windows=60,
            attacks_per_scenario=9,
            compromised_windows=20,
            eval_entities=30,
        )
        a, _ = run_synthetic_evaluation(light)
        b, _ = run_synthetic_evaluation(heavy)
        assert a.threshold == b.threshold
        assert a.training_scores == b.training_scores

    def test_the_threshold_is_the_quantile_of_the_training_scores(self) -> None:
        import numpy as np

        fitted, _ = run_synthetic_evaluation(EvaluationSetup(train_windows=48, n_estimators=50))
        assert fitted.threshold == pytest.approx(
            float(np.quantile(fitted.training_scores, ml_model.DEFAULT_THRESHOLD_QUANTILE))
        )

    def test_results_are_identical_across_processes_and_hash_seeds(self) -> None:
        """Reproducibility beyond one process: dict/set ordering must not leak into results."""
        code = (
            "import json;from app.modules.ml.evaluation import EvaluationSetup as S, "
            "run_synthetic_evaluation as r;"
            "m=r(S(train_windows=48,eval_windows=24,n_estimators=50))[1]['metrics'];"
            "print(json.dumps(m,sort_keys=True))"
        )
        outputs = []
        for hash_seed in ("1", "2"):
            env = {**os.environ, "PYTHONHASHSEED": hash_seed}
            done = subprocess.run(  # noqa: S603 - fixed argv, no shell, no user input
                [sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True
            )
            outputs.append(json.loads(done.stdout.strip().splitlines()[-1]))
        assert outputs[0] == outputs[1]

    def test_the_report_carries_uncertainty_for_the_small_attack_sample(
        self, report: dict[str, Any]
    ) -> None:
        m = report["metrics"]
        assert m["attack_windows"] < 100  # the limitation being disclosed
        for name in ("precision", "recall", "false_positive_rate"):
            low, high = m["confidence_intervals_95"][name]
            assert low <= m[name] <= high
        assert (
            m["confidence_intervals_95"]["recall"][1] - m["confidence_intervals_95"]["recall"][0]
            > 0.1
        )
        assert "few attack windows" in report["sample_size_notice"]
        assert "optimistic" in report["sample_size_notice"]
        for stats in report["per_scenario"].values():
            assert stats["recall_ci_95"] is not None

    def test_seed_sweep_reports_the_spread_not_one_lucky_run(self) -> None:
        sweep = seed_sweep(
            [1, 2, 3], EvaluationSetup(train_windows=48, eval_windows=24, n_estimators=50)
        )
        assert sweep["data_kind"] == "synthetic"
        for stats in sweep["summary"].values():
            assert stats["min"] <= stats["mean"] <= stats["max"]


class TestWilsonInterval:
    def test_known_values(self) -> None:
        assert wilson_interval(37, 40) == [0.8014, 0.9742]
        assert wilson_interval(3, 6) == [0.1876, 0.8124]

    def test_boundaries_stay_inside_zero_and_one(self) -> None:
        low, high = wilson_interval(6, 6) or [0, 0]
        assert 0.6 < low < 1.0
        assert high == 1.0
        low, high = wilson_interval(0, 6) or [1, 1]
        assert low == 0.0
        assert 0.0 < high < 0.5

    def test_nothing_to_estimate_is_none(self) -> None:
        assert wilson_interval(0, 0) is None
