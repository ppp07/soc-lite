"""Evaluation of the anomaly model on labelled windows, and the synthetic train/eval protocol.

Everything reported here comes from SYNTHETIC data (see ``synthetic.py``) and is labelled so.

Leakage and imbalance handling:
  * training and evaluation windows come from disjoint entity pools and the evaluation period
    starts after training ends (asserted, not just documented);
  * the alert threshold is a quantile of the TRAINING scores, fixed before evaluation data is
    looked at; nothing is tuned on the evaluation set;
  * attacks are rare, so accuracy is not reported. Precision, recall, false-positive rate, F1,
    ROC AUC and average precision are, together with prevalence, and precision is also projected
    to lower attack prevalences from the measured recall/FPR (clearly marked as a projection);
  * attack windows with too few events to be scored are counted as missed in ``recall_overall``.
"""

import math
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from app.modules.ml import model as ml_model
from app.modules.ml.features import WindowFeatures, build_windows, to_matrix
from app.modules.ml.synthetic import SCENARIOS, SyntheticSet, generate

DATA_KIND_SYNTHETIC = "synthetic"
PROJECTED_PREVALENCES = (0.01, 0.001)
SAMPLE_SIZE_NOTICE = (
    "The evaluation set holds few attack windows, so every figure carries wide uncertainty (95% "
    "intervals are reported). Benign evaluation traffic comes from the same simulated profiles as "
    "the training traffic, so the false-positive rate is optimistic compared with real, drifting "
    "networks."
)
SYNTHETIC_NOTICE = (
    "Computed on SIMULATED data produced by this project's own generator. It shows that the model "
    "separates these simulated patterns; it is not evidence of detection accuracy on real traffic."
)


@dataclass(frozen=True, slots=True)
class EvaluationSetup:
    window_seconds: int = 900
    min_events: int = 5
    train_windows: int = 96  # one day of 15-minute windows
    train_entities: int = 20
    eval_windows: int = 96
    eval_entities: int = 20
    attacks_per_scenario: int = 6
    compromised_windows: int = 10
    n_estimators: int = ml_model.DEFAULT_ESTIMATORS
    seed: int = ml_model.DEFAULT_SEED
    min_training_windows: int = 300


def _ratio(num: float, den: float) -> float | None:
    return round(num / den, 4) if den > 0 else None


def wilson_interval(successes: int, total: int, z: float = 1.96) -> list[float] | None:
    """95 % Wilson score interval for a proportion, or None when there is nothing to estimate.

    It quantifies only the sampling noise of THIS evaluation set (assuming its windows were
    independent draws). It says nothing about whether the simulated attacks resemble real ones.
    """
    if total <= 0:
        return None
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def classification_metrics(
    scores: Sequence[float] | np.ndarray[Any, Any], is_attack: Sequence[bool], threshold: float
) -> dict[str, Any]:
    """Threshold metrics plus ranking metrics. Metrics that are undefined are ``None``."""
    y = np.asarray(is_attack, dtype=bool)
    s = np.asarray(scores, dtype=np.float64)
    pred = s >= threshold
    tp = int(np.sum(pred & y))
    fp = int(np.sum(pred & ~y))
    fn = int(np.sum(~pred & y))
    tn = int(np.sum(~pred & ~y))
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    fpr = _ratio(fp, fp + tn)
    f1 = _ratio(2 * tp, 2 * tp + fp + fn)
    both = bool(y.any() and (~y).any())
    prevalence = _ratio(int(y.sum()), len(y))
    projected: dict[str, float | None] = {}
    if recall is not None and fpr is not None:
        for p in (prevalence, *PROJECTED_PREVALENCES):
            if p is None:
                continue
            denom = recall * p + fpr * (1 - p)
            projected[str(p)] = round(recall * p / denom, 4) if denom > 0 else None
    return {
        "windows": len(y),
        "attack_windows": int(y.sum()),
        "prevalence": prevalence,
        "threshold": round(float(threshold), 6),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "precision": precision,
        "recall": recall,
        "false_positive_rate": fpr,
        "f1": f1,
        "roc_auc": round(float(roc_auc_score(y, s)), 4) if both else None,
        "average_precision": round(float(average_precision_score(y, s)), 4) if both else None,
        "projected_precision_by_prevalence": projected,
        # 95 % Wilson intervals: with few attack windows the point estimates are loose.
        "confidence_intervals_95": {
            "precision": wilson_interval(tp, tp + fp),
            "recall": wilson_interval(tp, tp + fn),
            "false_positive_rate": wilson_interval(fp, fp + tn),
        },
    }


def _labelled(data: SyntheticSet, windows: Sequence[WindowFeatures]) -> list[str]:
    return [data.label_of(w.entity_key, w.window_start) for w in windows]


def run_synthetic_evaluation(
    setup: EvaluationSetup | None = None,
) -> tuple[ml_model.FittedModel, dict[str, Any]]:
    """Train on a synthetic benign period, evaluate on a later, entity-disjoint labelled period."""
    setup = setup or EvaluationSetup()
    window = timedelta(seconds=setup.window_seconds)
    t0 = datetime(2026, 1, 5, 0, 0, tzinfo=UTC)
    train_set = generate(
        seed=setup.seed, start=t0, windows=setup.train_windows, window=window,
        benign_entities=setup.train_entities, ip_prefix="10.1.0",
    )  # fmt: skip
    eval_start = t0 + setup.train_windows * window
    eval_set = generate(
        seed=setup.seed + 1,
        start=eval_start,
        windows=setup.eval_windows,
        window=window,
        benign_entities=setup.eval_entities,
        ip_prefix="10.2.0",
        attack_scenarios=SCENARIOS,
        attacks_per_scenario=setup.attacks_per_scenario,
        compromised_windows=setup.compromised_windows,
    )
    # Leakage guards: no shared entity, and every evaluation event is after every training event.
    shared = train_set.entities & eval_set.entities
    if shared:
        msg = "training and evaluation entities overlap"
        raise AssertionError(msg)
    if train_set.events[-1].timestamp >= eval_set.events[0].timestamp:
        msg = "evaluation period overlaps the training period"
        raise AssertionError(msg)
    far = eval_start + (setup.eval_windows + 1) * window
    train_build = build_windows(
        train_set.events, window=window, now=eval_start, min_events=setup.min_events,
        max_windows=1_000_000,
    )  # fmt: skip
    fitted = ml_model.train(
        to_matrix(train_build.windows), min_windows=setup.min_training_windows,
        n_estimators=setup.n_estimators, seed=setup.seed,
    )  # fmt: skip
    eval_build = build_windows(
        eval_set.events, window=window, now=far, min_events=setup.min_events, max_windows=1_000_000
    )  # fmt: skip
    scores = ml_model.score(fitted.estimator, to_matrix(eval_build.windows))
    labels = _labelled(eval_set, eval_build.windows)
    is_attack = [lab != "benign" for lab in labels]
    metrics = classification_metrics(scores, is_attack, fitted.threshold)

    injected = Counter(eval_set.labels.values())
    scored = Counter(lab for lab in labels if lab != "benign")
    flagged = Counter(
        lab
        for lab, sc in zip(labels, scores, strict=True)
        if lab != "benign" and sc >= fitted.threshold
    )
    per_scenario = {
        name: {
            "injected": injected[name],
            "scored": scored[name],
            "detected": flagged[name],
            "recall_of_injected": _ratio(flagged[name], injected[name]),
            "recall_ci_95": wilson_interval(flagged[name], injected[name]),
        }
        for name in SCENARIOS
    }
    total_injected = sum(injected.values())
    metrics["recall_overall"] = _ratio(sum(flagged.values()), total_injected)
    metrics["recall_overall_ci_95"] = wilson_interval(sum(flagged.values()), total_injected)
    metrics["attack_windows_injected"] = total_injected
    metrics["attack_windows_unscored_too_few_events"] = total_injected - sum(scored.values())
    return fitted, {
        "data_kind": DATA_KIND_SYNTHETIC,
        "notice": SYNTHETIC_NOTICE,
        "sample_size_notice": SAMPLE_SIZE_NOTICE,
        "protocol": {
            "split": "disjoint entities; evaluation period after training period",
            "threshold": f"{ml_model.DEFAULT_THRESHOLD_QUANTILE} quantile of training scores",
            "train_windows": len(train_build.windows),
            "train_entities": setup.train_entities,
            "eval_entities_benign": setup.eval_entities,
            "seed": setup.seed,
        },
        "metrics": metrics,
        "per_scenario": per_scenario,
    }


def seed_sweep(seeds: Sequence[int], base: EvaluationSetup | None = None) -> dict[str, Any]:
    """Re-run the whole protocol for several seeds to show how much the figures move.

    Each seed regenerates BOTH the training and the evaluation data (still disjoint), so the
    spread reflects sampling noise of the simulation, not real-world variability.
    """
    base = base or EvaluationSetup()
    keys = ("precision", "recall", "false_positive_rate", "roc_auc")
    per_key: dict[str, list[float]] = {k: [] for k in keys}
    for seed in seeds:
        m = run_synthetic_evaluation(replace(base, seed=seed))[1]["metrics"]
        for k in keys:
            if m[k] is not None:  # undefined for a seed (e.g. nothing flagged): left out, not 0
                per_key[k].append(float(m[k]))
    summary = {
        k: {
            "mean": round(float(np.mean(v)), 4),
            "min": round(min(v), 4),
            "max": round(max(v), 4),
        }
        for k, v in per_key.items()
        if v
    }
    return {"data_kind": DATA_KIND_SYNTHETIC, "seeds": list(seeds), "summary": summary}
