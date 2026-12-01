import math

import numpy as np
import pytest

from app.modules.ml import model as ml_model
from app.modules.ml.features import FEATURES, N_FEATURES


def baseline_matrix(n: int = 400, seed: int = 1) -> np.ndarray:
    rng = np.random.default_rng(seed)
    base = np.array([2.5, 0.05, 0.02, 0.9, 0.7, 1.2, 0.7, 0.7, 0.1, 0.0])
    return np.clip(base + rng.normal(0, 0.05, size=(n, N_FEATURES)), 0, None)


def test_training_refuses_too_few_windows_and_says_how_many() -> None:
    with pytest.raises(ml_model.InsufficientTrainingDataError) as info:
        ml_model.train(baseline_matrix(40), min_windows=300)
    assert (info.value.have, info.value.need) == (40, 300)


def test_training_rejects_a_matrix_of_the_wrong_shape() -> None:
    with pytest.raises(ml_model.ModelError):
        ml_model.train(np.zeros((500, 3)), min_windows=300)


def test_threshold_is_a_quantile_of_the_training_scores_only() -> None:
    fitted = ml_model.train(baseline_matrix(), min_windows=300)
    expected = float(np.quantile(fitted.training_scores, ml_model.DEFAULT_THRESHOLD_QUANTILE))
    assert fitted.threshold == pytest.approx(expected)
    share = np.mean(np.asarray(fitted.training_scores) >= fitted.threshold)
    assert 0.005 <= share <= 0.03  # ~1 % of the baseline flags, by construction


def test_training_is_reproducible_for_a_seed() -> None:
    a = ml_model.train(baseline_matrix(), min_windows=300, seed=7)
    b = ml_model.train(baseline_matrix(), min_windows=300, seed=7)
    assert a.threshold == b.threshold


def test_clear_outlier_scores_above_the_threshold_and_baseline_below() -> None:
    fitted = ml_model.train(baseline_matrix(), min_windows=300)
    outlier = baseline_matrix(1)[0].copy()
    outlier[[0, 1, 4]] = [7.0, 0.99, 3.5]
    scores = ml_model.score(fitted.estimator, np.vstack([baseline_matrix(1, seed=9), outlier]))
    assert scores[1] > fitted.threshold > scores[0]


def test_empty_input_scores_to_an_empty_array() -> None:
    fitted = ml_model.train(baseline_matrix(), min_windows=300)
    assert ml_model.score(fitted.estimator, np.empty((0, N_FEATURES))).shape == (0,)


def test_scoring_rejects_the_wrong_width() -> None:
    fitted = ml_model.train(baseline_matrix(), min_windows=300)
    with pytest.raises(ml_model.ModelError):
        ml_model.score(fitted.estimator, np.zeros((2, N_FEATURES + 1)))


@pytest.mark.parametrize("bad", [np.nan, np.inf, -np.inf, 1e300])
def test_non_finite_and_huge_values_never_produce_non_finite_scores(bad: float) -> None:
    fitted = ml_model.train(baseline_matrix(), min_windows=300)
    row = baseline_matrix(1)[0].copy()
    row[2] = bad
    scores = ml_model.score(fitted.estimator, row.reshape(1, -1))
    assert np.all(np.isfinite(scores))


def test_constant_features_and_identical_rows_do_not_break_training() -> None:
    fitted = ml_model.train(np.tile(baseline_matrix(1), (400, 1)), min_windows=300)
    assert all(s >= ml_model.SCALE_FLOOR for s in fitted.baseline.scale)
    assert math.isfinite(fitted.threshold)


def test_heavy_tailed_training_data_still_trains_and_scores() -> None:
    rng = np.random.default_rng(3)
    data = np.abs(rng.standard_cauchy(size=(500, N_FEATURES)))
    fitted = ml_model.train(data, min_windows=300)
    assert np.all(np.isfinite(ml_model.score(fitted.estimator, data[:10])))


def test_a_failing_estimator_becomes_a_model_error() -> None:
    class Broken:
        def score_samples(self, _x: object) -> np.ndarray:
            raise ValueError("boom")

    with pytest.raises(ml_model.ModelError):
        ml_model.score(Broken(), np.zeros((2, N_FEATURES)))


def test_explanation_names_the_deviating_features_in_plain_words() -> None:
    fitted = ml_model.train(baseline_matrix(), min_windows=300)
    row = baseline_matrix(1)[0].copy()
    row[0], row[1] = 6.0, 0.98
    contributions = ml_model.explain(row, fitted.baseline, FEATURES)
    assert {c.feature for c in contributions} >= {"failure_ratio", "event_count"}
    assert all(c.direction == "higher" for c in contributions)
    text = ml_model.describe(contributions)
    assert "share of failed authentications is higher than usual" in text


def test_explanation_for_a_typical_window_is_honest_about_having_nothing_to_point_at() -> None:
    fitted = ml_model.train(baseline_matrix(), min_windows=300)
    assert ml_model.explain(baseline_matrix(1, seed=5)[0], fitted.baseline, FEATURES) == []
    assert "no single measure" in ml_model.describe([])
