"""Isolation Forest training, scoring and analyst-facing explanations.

Score convention: ``-score_samples`` of scikit-learn's IsolationForest, i.e. the original
Isolation Forest anomaly score. Values near 0.5 mean "no clear distinction from the training
data"; closer to 1 means easier to isolate (more unusual). The alerting threshold is a quantile
of the *training* scores, never tuned on evaluation data.

Explanations are NOT an exact attribution of the forest's decision (IsolationForest has none).
They compare each feature of the window with the training baseline (robust median/scale) and name
the features that deviate most. That is stated wherever an explanation is shown.
"""

import math
import warnings
from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest

from app.modules.ml.features import FEATURES, N_FEATURES, FeatureSpec, Matrix, display_value

DEFAULT_ESTIMATORS = 200
DEFAULT_THRESHOLD_QUANTILE = 0.99
DEFAULT_SEED = 20_261_201
Z_CAP = 50.0
MAX_ABS = 1e6
SCALE_FLOOR = 0.1
TOP_CONTRIBUTIONS = 3
MIN_ABS_Z = 2.0  # a feature is only named if it is clearly off its baseline


class ModelError(Exception):
    """Training or scoring could not be completed. Never carries event content."""


class InsufficientTrainingDataError(ModelError):
    def __init__(self, have: int, need: int) -> None:
        super().__init__(f"need at least {need} training windows, have {have}")
        self.have, self.need = have, need


@dataclass(frozen=True, slots=True)
class Baseline:
    """Robust per-feature centre and spread of the training windows (model space)."""

    median: tuple[float, ...]
    scale: tuple[float, ...]


@dataclass(frozen=True, slots=True)
class FittedModel:
    estimator: IsolationForest
    threshold: float
    baseline: Baseline
    training_scores: tuple[float, ...]


@dataclass(frozen=True, slots=True)
class Contribution:
    feature: str
    label: str
    value: float  # display units
    baseline: float  # display units (training median)
    z: float
    direction: str  # "higher" | "lower"


def _check_matrix(matrix: Matrix) -> None:
    if matrix.ndim != 2 or matrix.shape[1] != N_FEATURES:
        msg = "feature matrix has the wrong shape"
        raise ModelError(msg)


def _finite(matrix: Matrix) -> Matrix:
    # Real features are tiny (log counts, 0-1 ratios); clipping keeps absurd inputs scorable.
    return np.clip(np.nan_to_num(matrix, nan=0.0, posinf=0.0, neginf=0.0), -MAX_ABS, MAX_ABS)


def compute_baseline(matrix: Matrix) -> Baseline:
    median = np.median(matrix, axis=0)
    mad = np.median(np.abs(matrix - median), axis=0) * 1.4826
    std = matrix.std(axis=0)
    scale = np.where(mad > 0, mad, std)
    scale = np.maximum(scale, SCALE_FLOOR)
    return Baseline(tuple(float(v) for v in median), tuple(float(v) for v in scale))


def train(
    matrix: Matrix,
    *,
    min_windows: int,
    n_estimators: int = DEFAULT_ESTIMATORS,
    threshold_quantile: float = DEFAULT_THRESHOLD_QUANTILE,
    seed: int = DEFAULT_SEED,
) -> FittedModel:
    """Fit on ``matrix`` (rows = windows). Refuses to fit when there is too little data."""
    _check_matrix(matrix)
    if len(matrix) < min_windows:
        raise InsufficientTrainingDataError(len(matrix), min_windows)
    if not 0.5 <= threshold_quantile < 1.0:
        msg = "threshold quantile must be in [0.5, 1)"
        raise ModelError(msg)
    clean = _finite(matrix)
    estimator = IsolationForest(
        n_estimators=n_estimators,
        max_samples=min(256, len(clean)),
        contamination="auto",
        random_state=seed,
        n_jobs=1,  # bounded CPU: no worker processes
    )
    try:
        estimator.fit(clean)
    except (ValueError, FloatingPointError) as exc:
        raise ModelError("the model could not be fitted") from exc
    scores = -estimator.score_samples(clean)
    threshold = float(np.quantile(scores, threshold_quantile))
    return FittedModel(
        estimator=estimator,
        threshold=threshold,
        baseline=compute_baseline(clean),
        training_scores=tuple(float(s) for s in scores),
    )


def score(estimator: IsolationForest, matrix: Matrix) -> Matrix:
    """Anomaly scores, one per row. An empty matrix scores to an empty array."""
    _check_matrix(matrix)
    if len(matrix) == 0:
        return np.empty(0, dtype=np.float64)
    with warnings.catch_warnings():
        warnings.simplefilter("error")  # a sklearn warning here means something is off: fail
        try:
            result = -estimator.score_samples(_finite(matrix))
        except (ValueError, FloatingPointError, AttributeError, TypeError, Warning) as exc:
            raise ModelError("the model could not score these windows") from exc
    if not np.all(np.isfinite(result)):
        raise ModelError("the model produced a non-finite score")
    return np.asarray(result, dtype=np.float64)


def explain(
    vector: Sequence[float], baseline: Baseline, features: Sequence[FeatureSpec] = FEATURES
) -> list[Contribution]:
    """The features of one window that deviate most from the training baseline."""
    contributions: list[Contribution] = []
    for i, spec in enumerate(features):
        z = (vector[i] - baseline.median[i]) / baseline.scale[i]
        if not math.isfinite(z):
            continue
        z = max(-Z_CAP, min(Z_CAP, z))
        if abs(z) < MIN_ABS_Z:
            continue
        contributions.append(
            Contribution(
                feature=spec.name,
                label=spec.label,
                value=round(display_value(spec, vector[i]), 3),
                baseline=round(display_value(spec, baseline.median[i]), 3),
                z=round(z, 2),
                direction="higher" if z > 0 else "lower",
            )
        )
    contributions.sort(key=lambda c: abs(c.z), reverse=True)
    return contributions[:TOP_CONTRIBUTIONS]


def describe(contributions: Sequence[Contribution]) -> str:
    """One plain-language sentence for the alert description."""
    if not contributions:
        return (
            "This activity pattern is unusual as a whole, but no single measure is far outside "
            "what was seen in training."
        )
    parts = [
        f"{c.label} is {c.direction} than usual "
        f"({_fmt(c.value)} against a typical {_fmt(c.baseline)})"
        for c in contributions
    ]
    return "Compared with the training baseline: " + "; ".join(parts) + "."


def _fmt(value: float) -> str:
    return (
        f"{value:.0f}" if abs(value - round(value)) < 0.05 and abs(value) >= 1 else f"{value:.2f}"
    )
