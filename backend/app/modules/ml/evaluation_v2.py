"""SYNTHETIC evaluation of the existing ML detector, v2 (Batch 4, stage 2).

Everything here is computed on SIMULATED data written by this project's authors (see
``synthetic_v2``). The numbers describe how the *unchanged* Isolation Forest separates these
simulated patterns; they are not accuracy, precision, recall or false-positive rates on any real
network, and no field is named "accuracy".

Isolation (a hard rule of this batch): this module only reads. It fits models in memory with the
existing ``ml_model.train``, never registers, stores or activates one, never retrains on its own
findings, changes no threshold, and touches no database, network or production service. The model,
features, thresholds and settings are used exactly as they are.

Arms
- ``A``       the v1 protocol, unchanged, run through the unmodified v1 code (reproduction check).
- ``B``       v2 attacks, typical benign traffic only, attack events with benign-like severity.
- ``C``       as ``B`` plus hard benign traffic the model never saw in training.
- ``B_as_v1`` as ``B`` but attack events carry the severity v1 gave them (ablation of the
              ``high_severity_ratio`` feature, which reads exactly that).

    python -m app.modules.ml.evaluation_v2 [--seeds N] [--per-cell N] [--arms B,C,B_as_v1]
"""

import argparse
import json
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

import numpy as np

from app.modules.detection.normalization import NormalizedEvent
from app.modules.detection.rules import ALL_RULES
from app.modules.detection.rules.base import RuleSkipped
from app.modules.ml import model as ml_model
from app.modules.ml import synthetic_v2 as sv
from app.modules.ml.evaluation import (
    EvaluationSetup,
    classification_metrics,
    run_synthetic_evaluation,
    seed_sweep,
    wilson_interval,
)
from app.modules.ml.features import FEATURE_NAMES, WindowFeatures, build_windows, to_matrix

DATA_KIND = "synthetic_v2_evaluation"
NOTICE = (
    "SYNTHETIC evaluation: simulated traffic and simulated attacks written by this project's "
    "authors, scored by the unchanged production model. Results describe these simulations only; "
    "they are not accuracy, precision, recall or false-positive rates on a real network."
)
CLAIMS_NOT_SUPPORTED = (
    "real-world detection accuracy, precision or recall",
    "operational false-positive rates or analyst workload on a real network",
    "any statement that a scenario here resembles a real attack campaign",
    "performance after real baseline drift (shift experiments are simulations)",
)
HEADLINE_SEEDS = tuple(range(1001, 1011))  # 10 seeds
DEFAULT_PER_CELL = 4  # attacks per (family, level) and seed
MIN_EVENTS = 5  # production default: ml_min_events_per_window
MIN_TRAINING_WINDOWS = 300  # production default: ml_min_training_windows
LOOKBACK_SECONDS = 3_600  # production default: ml_lookback_seconds
MAX_ALERTS_PER_RUN = 25  # production default: ml_max_alerts_per_run
PLACES = 4  # reported precision: keeps the JSON stable across platforms

Key = tuple[str, datetime]


@dataclass(frozen=True, slots=True)
class Arm:
    name: str
    description: str
    severity_mode: sv.SeverityMode
    hard_benign_per_category: int


ARMS: dict[str, Arm] = {
    "B": Arm(
        "B", "v2 attacks, typical benign traffic, benign-like attack severity", "benign_like", 0
    ),
    "C": Arm("C", "arm B plus hard benign traffic unseen in training", "benign_like", 2),
    "B_as_v1": Arm("B_as_v1", "arm B with attack severity as in v1 (ablation)", "as_v1", 0),
}


@dataclass(frozen=True, slots=True)
class Scored:
    score: float
    event_count: int
    first_seen: datetime
    last_seen: datetime


# --- model and scoring (the existing code, used as is) ---


def training_matrix(train: sv.SyntheticSetV2) -> Any:
    end = train.start + train.windows * train.window
    built = build_windows(
        train.events, window=train.window, now=end, min_events=MIN_EVENTS, max_windows=10**7
    )
    return to_matrix(built.windows)


def fit(train: sv.SyntheticSetV2) -> ml_model.FittedModel:
    """Fit in memory with the production settings. Nothing is stored or registered."""
    return ml_model.train(training_matrix(train), min_windows=MIN_TRAINING_WINDOWS)


def score_events(
    fitted: ml_model.FittedModel,
    events: Sequence[NormalizedEvent],
    window: timedelta,
    now: datetime,
) -> dict[Key, Scored]:
    built = build_windows(events, window=window, now=now, min_events=MIN_EVENTS, max_windows=10**7)
    scores = ml_model.score(fitted.estimator, to_matrix(built.windows))
    return {
        (w.entity_key, w.window_start): Scored(float(s), w.event_count, w.first_seen, w.last_seen)
        for w, s in zip(built.windows, scores, strict=True)
    }


def score_set(fitted: ml_model.FittedModel, data: sv.SyntheticSetV2) -> dict[Key, Scored]:
    now = data.start + (data.windows + 1) * data.window
    return score_events(fitted, data.events, data.window, now)


# --- statistics helpers ---


def _r(value: float | None) -> float | None:
    return None if value is None else round(float(value), PLACES)


def spread(values: Sequence[float | None]) -> dict[str, Any] | None:
    """Across-seed spread. ``None`` entries (undefined metric) are left out, never read as 0."""
    xs = [float(v) for v in values if v is not None]
    if not xs:
        return None
    arr = np.asarray(xs, dtype=np.float64)
    return {
        "n_seeds": len(xs),
        "mean": _r(arr.mean()),
        "min": _r(arr.min()),
        "max": _r(arr.max()),
        "p2_5": _r(np.percentile(arr, 2.5)),
        "p97_5": _r(np.percentile(arr, 97.5)),
    }


def _ratio(num: float, den: float) -> float | None:
    return round(num / den, PLACES) if den > 0 else None


# --- per-cell metrics ---


def cell_counts(
    records: Sequence[sv.AttackRecord],
    scored: Mapping[Key, Scored],
    threshold: float,
    window: timedelta,
    *,
    benign_flagged: frozenset[Key] = frozenset(),
    benign_fpr: float = 0.0,
) -> dict[str, Any]:
    """What happened to the windows of one cell's attacks.

    A window that was never scored (too few events) is a miss, never silently dropped.

    An attack with many windows is *detected* by chance whenever any one of them is flagged,
    which a small false-positive rate makes likely. So three figures are kept apart:
    ``attacks_detected`` (any window flagged), ``attacks_detected_attributable`` (a flagged window
    that is not also flagged in the same traffic without any attack) and
    ``chance_expected_detected`` (what the benign false-positive rate alone would give).
    """
    windows: set[Key] = set()
    detected = attributable = never_scored = 0
    chance = 0.0
    first_flag_delay: list[int] = []
    for record in records:
        keys = sorted(set(record.windows), key=lambda k: (k[1], k[0]))
        windows.update(keys)
        scored_keys = [k for k in keys if k in scored]
        hits = [k for k in scored_keys if scored[k].score >= threshold]
        if not scored_keys:
            never_scored += 1
        chance += 1 - (1 - benign_fpr) ** len(scored_keys)
        if hits:
            detected += 1
            first = min(k[1] for k in keys)
            first_flag_delay.append(int((min(k[1] for k in hits) - first) / window))
        if any(k not in benign_flagged for k in hits):
            attributable += 1
    scored_windows = [k for k in windows if k in scored]
    flagged = [k for k in scored_windows if scored[k].score >= threshold]
    return {
        "attacks": len(records),
        "attacks_detected": detected,
        "attacks_detected_attributable": attributable,
        "chance_expected_detected": round(chance, PLACES),
        "attacks_never_scored": never_scored,
        "windows": len(windows),
        "windows_scored": len(scored_windows),
        "windows_unscored": len(windows) - len(scored_windows),
        "windows_flagged": len(flagged),
        "windows_flagged_without_attack_too": sum(k in benign_flagged for k in flagged),
        "first_flag_delay_windows": sorted(first_flag_delay),
    }


def cell_ranking(
    counts_keys: set[Key],
    scored: Mapping[Key, Scored],
    benign: Mapping[Key, Scored],
    threshold: float,
) -> dict[str, Any]:
    """Threshold-free and one-cell-versus-benign metrics, on the windows that were scored."""
    attack_scores = [scored[k].score for k in sorted(counts_keys) if k in scored]
    benign_scores = [s.score for k, s in sorted(benign.items()) if k not in counts_keys]
    if not attack_scores:
        return {
            "precision_vs_benign": None,
            "roc_auc": None,
            "average_precision": None,
            "prevalence": None,
            "fpr": None,
        }
    m = classification_metrics(
        [*attack_scores, *benign_scores],
        [True] * len(attack_scores) + [False] * len(benign_scores),
        threshold,
    )
    return {
        "precision_vs_benign": m["precision"],
        "roc_auc": m["roc_auc"],
        "average_precision": m["average_precision"],
        "prevalence": m["prevalence"],
        "fpr": m["false_positive_rate"],
    }


def benign_breakdown(
    data: sv.SyntheticSetV2, scored: Mapping[Key, Scored], threshold: float
) -> dict[str, Any]:
    """False positives by benign category, from a set with no attacks in it."""
    scored_n: Counter[str] = Counter()
    flagged_n: Counter[str] = Counter()
    for (entity, w_start), s in scored.items():
        label = data.label_of(entity, w_start)
        category = "typical" if label.category == sv.BENIGN else label.category
        scored_n[category] += 1
        flagged_n[category] += s.score >= threshold
    days = data.windows * data.window.total_seconds() / 86_400
    hosts = len(data.benign_entities)
    total_flagged = sum(flagged_n.values())
    return {
        "categories": {
            c: {
                "windows_scored": scored_n[c],
                "windows_flagged": flagged_n[c],
                "false_positive_rate": _ratio(flagged_n[c], scored_n[c]),
            }
            for c in sorted(scored_n)
        },
        "windows_scored": sum(scored_n.values()),
        "windows_flagged": total_flagged,
        "false_positive_rate": _ratio(total_flagged, sum(scored_n.values())),
        "flagged_windows_per_100_host_days": _ratio(100 * total_flagged, hosts * days),
    }


# --- production-like run simulation (alert cap) ---


@dataclass(frozen=True, slots=True)
class RunScores:
    """The windows one simulated scoring run saw, with their scores."""

    run: int
    windows: list[WindowFeatures]
    scores: list[float]


Order = Literal["score", "random", "reverse"]


def scored_runs(
    events: Sequence[NormalizedEvent],
    data: sv.SyntheticSetV2,
    scorer: Callable[[list[WindowFeatures]], list[float]],
    *,
    lookback_seconds: int = LOOKBACK_SECONDS,
) -> list[RunScores]:
    """Score what each run of the real service would see: the last hour, oldest window partial.

    This is the expensive half of the simulation; the cap and ordering are replayed on it
    separately (``replay_runs``), so several orderings cost one scoring pass.
    """
    times = [e.timestamp for e in events]
    window = data.window
    runs: list[RunScores] = []
    for run in range(1, data.windows + 1):
        now = data.start + run * window
        lo = bisect_left(times, now - timedelta(seconds=lookback_seconds) - window)
        hi = bisect_right(times, now)
        built = build_windows(
            events[lo:hi], window=window, now=now, min_events=MIN_EVENTS, max_windows=10**7
        )
        runs.append(RunScores(run, built.windows, scorer(built.windows)))
    return runs


def replay_runs(
    runs: Sequence[RunScores],
    data: sv.SyntheticSetV2,
    threshold: float,
    *,
    cap: int = MAX_ALERTS_PER_RUN,
    order: Order = "score",
    order_seed: int = 0,
) -> dict[str, Any]:
    """Apply the alert cap run by run.

    ``order="score"`` is what the service does (highest score first). ``random`` and ``reverse``
    are counterfactuals for analysis only: they show how much the score ordering protects
    attack alerts when benign anomalies compete for the same slots.

    A window next to an already-alerted one from the same source is merged into that alert (an
    update, not counted against the cap): an approximation of the real merge rule.
    """
    window = data.window
    created: dict[Key, int] = {}
    merged: set[Key] = set()
    last_seen: dict[str, datetime] = {}
    handled: set[Key] = set()
    ever_flagged: set[Key] = set()
    scores_of: dict[Key, float] = {}
    first_flag_run: dict[Key, int] = {}
    capped_runs = capped_windows = max_candidates = 0
    for rs in runs:
        anomalies = [(w, s) for w, s in zip(rs.windows, rs.scores, strict=True) if s >= threshold]
        anomalies.sort(key=lambda it: (-it[1], it[0].entity_key, it[0].window_start))
        if order == "reverse":
            anomalies.reverse()
        elif order == "random":
            sv.stream(order_seed, "cap-order", str(rs.run)).shuffle(anomalies)
        new = candidates = 0
        capped_here = False
        for w, s in anomalies:
            key = (w.entity_key, w.window_start)
            ever_flagged.add(key)
            first_flag_run.setdefault(key, rs.run)
            scores_of[key] = max(s, scores_of.get(key, s))
            if key in handled:
                continue
            prev = last_seen.get(w.entity_key)
            if prev is not None and w.first_seen <= prev + window:
                merged.add(key)
                handled.add(key)
                last_seen[w.entity_key] = max(prev, w.last_seen)
                continue
            candidates += 1
            if new >= cap:
                capped_windows += 1
                capped_here = True
                continue
            new += 1
            created[key] = rs.run
            handled.add(key)
            last_seen[w.entity_key] = w.last_seen
        max_candidates = max(max_candidates, candidates)
        capped_runs += capped_here
    alerted = set(created) | merged
    lost = ever_flagged - alerted
    attack_keys = {k for r in data.attacks.values() for k in r.windows}
    flagged_attacks = [
        r for r in data.attacks.values() if any(k in ever_flagged for k in r.windows)
    ]
    alerted_attacks = [r for r in data.attacks.values() if any(k in alerted for k in r.windows)]
    displaced = [r for r in flagged_attacks if not any(k in alerted for k in r.windows)]
    days = data.windows * window.total_seconds() / 86_400
    benign_created = [k for k in created if k not in attack_keys]

    def delays(keys: list[Key]) -> list[int]:
        """Runs between a window first being flagged and its alert being created."""
        return [created[k] - first_flag_run[k] for k in keys if k in created]

    attack_delays = delays([k for k in created if k in attack_keys])
    benign_delays = delays(benign_created)

    def median(keys: set[Key] | list[Key]) -> float | None:
        vals = [scores_of[k] for k in keys if k in scores_of]
        return _r(float(np.median(vals))) if vals else None

    return {
        "order": order,
        "cap": cap,
        "runs": len(runs),
        "flagged_windows": len(ever_flagged),
        "alerts_created": len(created),
        "windows_merged_into_existing_alert": len(merged),
        "windows_lost_to_cap": len(lost),
        "attack_windows_lost_to_cap": len(lost & attack_keys),
        "benign_windows_lost_to_cap": len(lost - attack_keys),
        "cap_hits": capped_windows,
        "runs_where_the_cap_bound": capped_runs,
        "max_new_candidates_in_one_run": max_candidates,
        "attacks": len(data.attacks),
        "attacks_flagged": len(flagged_attacks),
        "attacks_with_an_alert": len(alerted_attacks),
        "attacks_displaced_by_the_cap": len(displaced),
        "benign_alerts_created": len(benign_created),
        "benign_alerts_per_100_host_days": _ratio(
            100 * len(benign_created), len(data.benign_entities) * days
        ),
        "attack_alert_delay_runs_median": float(np.median(attack_delays))
        if attack_delays
        else None,
        "attack_alert_delay_runs_max": max(attack_delays) if attack_delays else None,
        "benign_alert_delay_runs_max": max(benign_delays) if benign_delays else None,
        "median_score_of_windows_lost_to_cap": median(lost),
        "median_score_of_alerted_windows": median(alerted),
    }


def simulate_production_runs(
    events: Sequence[NormalizedEvent],
    data: sv.SyntheticSetV2,
    scorer: Callable[[list[WindowFeatures]], list[float]],
    threshold: float,
    *,
    cap: int = MAX_ALERTS_PER_RUN,
    lookback_seconds: int = LOOKBACK_SECONDS,
) -> dict[str, Any]:
    """Replay the scoring service once per window: re-score the last hour, cap new alerts."""
    runs = scored_runs(events, data, scorer, lookback_seconds=lookback_seconds)
    return replay_runs(runs, data, threshold, cap=cap)


def _model_scorer(fitted: ml_model.FittedModel) -> Callable[[list[WindowFeatures]], list[float]]:
    def scorer(windows: list[WindowFeatures]) -> list[float]:
        return [float(s) for s in ml_model.score(fitted.estimator, to_matrix(windows))]

    return scorer


# Attacks of these families land on the benign hosts themselves, so two levels of one family
# would overlap on the same hosts and windows. Each level therefore gets its own generated set.
# (Every other family uses attacker-only sources, so its levels cannot interfere.)
HOST_BASED = frozenset({"compromised_host", "shared_account_low_rate"})

# One attack per family at its middle level: a small, realistic-looking mixture rather than a
# window count dominated by attacks that span a whole day.
MIXED_PLAN: tuple[sv.AttackPlan, ...] = tuple(
    sv.AttackPlan(f.name, f.levels[len(f.levels) // 2], 1) for f in sv.FAMILIES
)


def cell_groups(
    family: sv.FamilySpec, per_cell: int
) -> list[tuple[tuple[str, ...], tuple[sv.AttackPlan, ...]]]:
    """Groups of levels that can share one generated set, with the plan that builds it."""
    if family.name in HOST_BASED:
        return [((lv,), (sv.AttackPlan(family.name, lv, per_cell),)) for lv in family.levels]
    plan = tuple(sv.AttackPlan(family.name, lv, per_cell) for lv in family.levels)
    return [(family.levels, plan)]


# --- one seed of one arm ---


def run_seed(
    seed: int, arm: Arm, per_cell: int = DEFAULT_PER_CELL, setup: sv.SplitSetup | None = None
) -> dict[str, Any]:
    base = setup or sv.SplitSetup()
    cfg = sv.SplitSetup(
        window_seconds=base.window_seconds,
        train_windows=base.train_windows,
        train_entities=base.train_entities,
        eval_windows=base.eval_windows,
        eval_entities=base.eval_entities,
        hard_benign_per_category=arm.hard_benign_per_category,
        attacks_per_cell=per_cell,
        severity_mode=arm.severity_mode,
    )
    split = sv.make_split(seed, cfg)
    fitted = fit(split.train)
    threshold = fitted.threshold
    window = split.evaluation.window
    window_s = cfg.window_seconds

    def build(plan: Sequence[sv.AttackPlan]) -> sv.SyntheticSetV2:
        return sv.generate_v2(
            seed=seed,
            role="eval",
            start=split.evaluation.start,
            windows=cfg.eval_windows,
            window=window,
            benign_entities=cfg.eval_entities,
            ip_prefix="10.2.0",
            plan=plan,
            hard_benign_per_category=arm.hard_benign_per_category,
            severity_mode=arm.severity_mode,
        )

    benign_set = build(())
    benign_scored = score_set(fitted, benign_set)
    benign = benign_breakdown(benign_set, benign_scored, threshold)
    benign_flagged = frozenset(k for k, s in benign_scored.items() if s.score >= threshold)
    benign_fpr = float(benign["false_positive_rate"] or 0.0)

    cells: dict[str, dict[str, Any]] = {}
    for family in sv.FAMILIES:
        for levels, plan in cell_groups(family, per_cell):
            data = build(plan)
            scored = score_set(fitted, data)
            for level in levels:
                records = [
                    r for r in data.attacks.values() if r.family == family.name and r.level == level
                ]
                counts = cell_counts(
                    records,
                    scored,
                    threshold,
                    window,
                    benign_flagged=benign_flagged,
                    benign_fpr=benign_fpr,
                )
                cell_keys = {k for r in records for k in r.windows}
                cells.setdefault(family.name, {})[level] = {
                    **counts,
                    **cell_ranking(cell_keys, scored, benign_scored, threshold),
                }

    mixed = build(MIXED_PLAN)
    mixed_scored = score_set(fitted, mixed)
    attack_keys = {k for r in mixed.attacks.values() for k in r.windows}
    keys = sorted(mixed_scored)
    is_attack = [k in attack_keys for k in keys]
    overall = classification_metrics([mixed_scored[k].score for k in keys], is_attack, threshold)
    unscored_attack = len(attack_keys) - sum(k in mixed_scored for k in attack_keys)
    overall["attack_windows_unscored"] = unscored_attack
    flagged_attack = sum(
        mixed_scored[k].score >= threshold for k in attack_keys if k in mixed_scored
    )
    overall["recall_including_unscored"] = _ratio(flagged_attack, len(attack_keys))
    simulation = simulate_production_runs(mixed.events, mixed, _model_scorer(fitted), threshold)
    matrix = training_matrix(split.train)
    lows, highs = matrix.min(axis=0), matrix.max(axis=0)
    constant = [n for n, lo, hi in zip(FEATURE_NAMES, lows, highs, strict=True) if hi == lo]
    return {
        "seed": seed,
        "threshold": _r(threshold),
        "training_windows": len(fitted.training_scores),
        "window_seconds": window_s,
        "benign": benign,
        "cells": cells,
        "mixed": overall,
        "constant_training_features": constant,
        "label_overlaps": int(mixed.meta["label_overlaps"]),
        "production_like_runs": simulation,
    }


# --- aggregation across seeds ---


def aggregate_cells(runs: Sequence[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for family in sv.FAMILIES:
        out[family.name] = {}
        for level in family.levels:
            rows = [r["cells"][family.name][level] for r in runs]
            att = sum(r["attacks"] for r in rows)
            det = sum(r["attacks_detected"] for r in rows)
            attr = sum(r["attacks_detected_attributable"] for r in rows)
            chance = sum(r["chance_expected_detected"] for r in rows)
            win = sum(r["windows"] for r in rows)
            flagged = sum(r["windows_flagged"] for r in rows)
            scored_w = sum(r["windows_scored"] for r in rows)
            delays = sorted(d for r in rows for d in r["first_flag_delay_windows"])
            out[family.name][level] = {
                "attacks": att,
                "attack_recall_any_window": _ratio(det, att),
                "attack_recall_attributable": _ratio(attr, att),
                "attack_recall_attributable_pooled_ci_95": wilson_interval(attr, att),
                "attack_recall_expected_by_chance_alone": _ratio(chance, att),
                "attack_recall_attributable_by_seed": spread(
                    [_ratio(r["attacks_detected_attributable"], r["attacks"]) for r in rows]
                ),
                "window_recall_incl_unscored": _ratio(flagged, win),
                "window_recall_by_seed": spread(
                    [_ratio(r["windows_flagged"], r["windows"]) for r in rows]
                ),
                "windows": win,
                "windows_flagged_without_attack_too": sum(
                    r["windows_flagged_without_attack_too"] for r in rows
                ),
                "unscored_share": _ratio(win - scored_w, win),
                "attacks_never_scored": sum(r["attacks_never_scored"] for r in rows),
                "median_windows_to_first_flag": (float(np.median(delays)) if delays else None),
                "roc_auc": spread([r["roc_auc"] for r in rows]),
                "average_precision": spread([r["average_precision"] for r in rows]),
                "precision_vs_benign": spread([r["precision_vs_benign"] for r in rows]),
            }
    return out


def aggregate_arm(runs: Sequence[dict[str, Any]], arm: Arm) -> dict[str, Any]:
    keys = (
        "precision",
        "recall",
        "false_positive_rate",
        "f1",
        "roc_auc",
        "average_precision",
        "recall_including_unscored",
        "prevalence",
    )
    categories = sorted({c for r in runs for c in r["benign"]["categories"]})
    sim_keys = (
        "flagged_windows",
        "alerts_created",
        "windows_lost_to_cap",
        "cap_hits",
        "benign_alerts_per_100_host_days",
    )
    return {
        "arm": arm.name,
        "description": arm.description,
        "severity_mode": arm.severity_mode,
        "hard_benign_per_category": arm.hard_benign_per_category,
        "seeds": [r["seed"] for r in runs],
        "mixed_set": {k: spread([r["mixed"][k] for r in runs]) for k in keys}
        | {
            f"precision_projected_at_prevalence_{p}": spread(
                [r["mixed"]["projected_precision_by_prevalence"].get(p) for r in runs]
            )
            for p in ("0.01", "0.001")
        },
        "features_constant_in_training": {
            name: sum(name in r["constant_training_features"] for r in runs)
            for name in FEATURE_NAMES
            if any(name in r["constant_training_features"] for r in runs)
        },
        "benign_false_positive_rate": spread([r["benign"]["false_positive_rate"] for r in runs]),
        "benign_flagged_windows_per_100_host_days": spread(
            [r["benign"]["flagged_windows_per_100_host_days"] for r in runs]
        ),
        "benign_by_category": {
            c: {
                "false_positive_rate": spread(
                    [r["benign"]["categories"].get(c, {}).get("false_positive_rate") for r in runs]
                ),
                "windows_scored": sum(
                    r["benign"]["categories"].get(c, {}).get("windows_scored", 0) for r in runs
                ),
                "windows_flagged": sum(
                    r["benign"]["categories"].get(c, {}).get("windows_flagged", 0) for r in runs
                ),
            }
            for c in categories
        },
        "cells": aggregate_cells(runs),
        "production_like_runs": {
            k: spread([r["production_like_runs"][k] for r in runs]) for k in sim_keys
        }
        | {
            "attacks_with_an_alert_share": spread(
                [
                    _ratio(
                        r["production_like_runs"]["attacks_with_an_alert"],
                        r["production_like_runs"]["attacks"],
                    )
                    for r in runs
                ]
            )
        },
        "thresholds": spread([r["threshold"] for r in runs]),
    }


# --- cross-detector coverage (rules read-only; analytical) ---


def _hit(entity_keys: set[str], targets: set[str]) -> bool:
    """Whether any detection is keyed on one of the attack's entities (IPs or victim account)."""
    return any(set(k.split("|")) & targets for k in entity_keys)


def rule_detections(events: Sequence[NormalizedEvent], now: datetime) -> dict[str, set[str]]:
    """Every rule, shipped defaults, evaluated once over the evaluation period (read-only).

    Disabled-by-default rules are evaluated too, but only for analysis: this changes no
    configuration and says nothing about what is active in a deployment.
    """
    out: dict[str, set[str]] = {}
    for rule in ALL_RULES:
        try:
            found = rule.evaluate(events, rule.default_params(), now)
        except RuleSkipped:
            found = []
        out[rule.key] = {d.entity_key for d in found}
    return out


def coverage_for_seed(
    seed: int, arm: Arm, per_cell: int, setup: sv.SplitSetup | None = None
) -> dict[str, Any]:
    """For each (family, level): which kinds of detector alerted on how many attacks."""
    base = setup or sv.SplitSetup()
    cfg = sv.SplitSetup(
        window_seconds=base.window_seconds,
        train_windows=base.train_windows,
        train_entities=base.train_entities,
        eval_windows=base.eval_windows,
        eval_entities=base.eval_entities,
        hard_benign_per_category=arm.hard_benign_per_category,
        attacks_per_cell=1,
        severity_mode=arm.severity_mode,
    )
    split = sv.make_split(seed, cfg)
    fitted = fit(split.train)
    window = split.evaluation.window
    start = split.evaluation.start
    now = start + (base.eval_windows + 1) * window
    benign_set = sv.generate_v2(
        seed=seed,
        role="eval",
        start=start,
        windows=base.eval_windows,
        window=window,
        benign_entities=base.eval_entities,
        ip_prefix="10.2.0",
        hard_benign_per_category=arm.hard_benign_per_category,
        severity_mode=arm.severity_mode,
    )
    benign_rules = rule_detections(benign_set.events, now)
    benign_ml = {k for k, s in score_set(fitted, benign_set).items() if s.score >= fitted.threshold}
    enabled = {r.key for r in ALL_RULES if r.enabled_by_default}
    out: dict[str, Any] = {}
    for family in sv.FAMILIES:
        for levels, plan in cell_groups(family, per_cell):
            data = sv.generate_v2(
                seed=seed,
                role="eval",
                start=start,
                windows=base.eval_windows,
                window=window,
                benign_entities=base.eval_entities,
                ip_prefix="10.2.0",
                plan=plan,
                hard_benign_per_category=arm.hard_benign_per_category,
                severity_mode=arm.severity_mode,
            )
            rules = rule_detections(data.events, now)
            ml_scored = score_set(fitted, data)
            for level in levels:
                records = [
                    r for r in data.attacks.values() if r.family == family.name and r.level == level
                ]
                tally = Counter[str]()
                for r in records:
                    targets = set(r.entities) | (
                        {f"user:{r.victim_user}"} if r.victim_user else set()
                    )
                    orig = any(
                        _hit(rules[k] - benign_rules[k], targets) for k in rules if k in enabled
                    )
                    new = any(
                        _hit(rules[k] - benign_rules[k], targets) for k in rules if k not in enabled
                    )
                    ml = any(
                        k in ml_scored
                        and ml_scored[k].score >= fitted.threshold
                        and k not in benign_ml
                        for k in r.windows
                    )
                    tally["attacks"] += 1
                    tally["rules_enabled_by_default"] += orig
                    tally["rules_disabled_by_default_analytical"] += new
                    tally["ml_advisory"] += ml
                    tally["none"] += not (orig or new or ml)
                    tally["active_rules_or_ml"] += orig or ml
                out.setdefault(family.name, {})[level] = dict(tally)
    return out


def aggregate_coverage(per_seed: Sequence[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for family in sv.FAMILIES:
        out[family.name] = {}
        for level in family.levels:
            total: Counter[str] = Counter()
            for seed_cov in per_seed:
                total.update(seed_cov[family.name][level])
            att = total["attacks"]
            out[family.name][level] = {
                "attacks": att,
                **{
                    k: _ratio(total[k], att)
                    for k in (
                        "rules_enabled_by_default",
                        "rules_disabled_by_default_analytical",
                        "ml_advisory",
                        "active_rules_or_ml",
                        "none",
                    )
                },
            }
    return out


# --- arm A: the v1 protocol, unchanged ---

DOCUMENTED_V1: dict[str, Any] = {
    "seed": 20261201,
    "headline": {
        "precision": 0.74,
        "recall": 0.925,
        "false_positive_rate": 0.0077,
        "roc_auc": 0.997,
        "average_precision": 0.884,
        "threshold": 0.648,
        "true_positives": 37,
        "false_positives": 13,
        "false_negatives": 3,
    },
    "sweep_seeds_1_to_10": {
        "precision": {"min": 0.615, "max": 0.787, "mean": 0.692},
        "recall": {"min": 0.90, "max": 1.0, "mean": 0.953},
        "false_positive_rate": {"min": 0.0061, "max": 0.015, "mean": 0.0104},
        "roc_auc": {"min": 0.995, "max": 0.999},
    },
}


def v1_reproduction(sweep_seeds: Sequence[int] = tuple(range(1, 11))) -> dict[str, Any]:
    """Run the unmodified v1 protocol and compare it with the figures in the ML docs."""
    _, report = run_synthetic_evaluation(EvaluationSetup())
    m = report["metrics"]
    doc = DOCUMENTED_V1["headline"]
    checks: dict[str, bool] = {
        "precision": round(m["precision"], 3) == doc["precision"],
        "recall": round(m["recall"], 3) == doc["recall"],
        "false_positive_rate": round(m["false_positive_rate"], 4) == doc["false_positive_rate"],
        "roc_auc": round(m["roc_auc"], 3) == doc["roc_auc"],
        "average_precision": round(m["average_precision"], 3) == doc["average_precision"],
        "threshold": round(m["threshold"], 3) == doc["threshold"],
        "true_positives": m["true_positives"] == doc["true_positives"],
        "false_positives": m["false_positives"] == doc["false_positives"],
        "false_negatives": m["false_negatives"] == doc["false_negatives"],
    }
    out: dict[str, Any] = {
        "protocol": "unmodified v1 code (run_synthetic_evaluation / seed_sweep)",
        "headline_seed": DOCUMENTED_V1["seed"],
        "headline": {
            k: m[k]
            for k in (
                "precision",
                "recall",
                "false_positive_rate",
                "roc_auc",
                "average_precision",
                "threshold",
                "true_positives",
                "false_positives",
                "false_negatives",
            )
        },
        "projected_precision_by_prevalence": m["projected_precision_by_prevalence"],
        "attack_prevalence": m["prevalence"],
        "per_scenario_recall": {
            k: v["recall_of_injected"] for k, v in report["per_scenario"].items()
        },
        "documented": doc,
        "matches_documented_headline": checks,
        "all_headline_figures_match": all(checks.values()),
    }
    if sweep_seeds:
        summary = seed_sweep(list(sweep_seeds))["summary"]
        documented = DOCUMENTED_V1["sweep_seeds_1_to_10"]
        sweep_ok = all(
            round(summary[k][stat], 3 if k != "false_positive_rate" else 4) == want
            for k, wants in documented.items()
            for stat, want in wants.items()
        )
        out["sweep"] = {
            "seeds": list(sweep_seeds),
            "summary": summary,
            "documented": documented,
            "matches_documented": sweep_ok,
        }
    return out


# --- top level ---


def run_evaluation(
    seeds: Sequence[int] = HEADLINE_SEEDS,
    arms: Sequence[str] = ("B", "C", "B_as_v1"),
    per_cell: int = DEFAULT_PER_CELL,
    coverage_seeds: int = 0,
    include_v1: bool = True,
    setup: sv.SplitSetup | None = None,
    keep_per_seed: bool = False,
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "data_kind": DATA_KIND,
        "notice": NOTICE,
        "claims_not_supported": list(CLAIMS_NOT_SUPPORTED),
        "protocol": {
            "seeds": list(seeds),
            "attacks_per_cell_per_seed": per_cell,
            "model": "unchanged IsolationForest, production defaults, fitted in memory only",
            "threshold": "0.99 quantile of training scores, as in production",
            "min_events_per_window": MIN_EVENTS,
            "unscored_attack_windows": "counted as misses, never dropped",
            "uncertainty": "across-seed spread (n seeds; percentiles interpolated) plus pooled "
            "Wilson intervals, which describe sampling noise only",
            "catalogue": sv.catalogue(),
        },
        "arms": {},
    }
    if include_v1:
        report["arm_A_v1_reproduction"] = v1_reproduction()
    for name in arms:
        arm = ARMS[name]
        runs = [run_seed(s, arm, per_cell, setup) for s in seeds]
        report["arms"][name] = aggregate_arm(runs, arm)
        if keep_per_seed:  # every seed's own result, not only the spread across them
            report["arms"][name]["per_seed"] = runs
    if coverage_seeds:
        arm = ARMS["B"]
        cov = [
            coverage_for_seed(s, arm, per_cell, setup=setup) for s in list(seeds)[:coverage_seeds]
        ]
        report["coverage_matrix"] = {
            "arm": "B",
            "seeds": list(seeds)[:coverage_seeds],
            "meaning": (
                "Share of attacks alerted by each detector kind. 'rules_enabled_by_default' is the "
                "original rules as shipped; 'rules_disabled_by_default_analytical' are the three "
                "long-horizon rules, registered but OFF by default, evaluated here for analysis "
                "only; 'ml_advisory' is the model (off unless ml_enabled is set). Rules were "
                "evaluated once over the 24h evaluation period. Alerts also present without the "
                "attack are not credited to it."
            ),
            "cells": aggregate_coverage(cov),
        }
    return report


def render(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Synthetic ML evaluation v2")
    parser.add_argument("--seeds", type=int, default=len(HEADLINE_SEEDS))
    parser.add_argument("--per-cell", type=int, default=DEFAULT_PER_CELL)
    parser.add_argument("--arms", default="B,C,B_as_v1")
    parser.add_argument("--coverage-seeds", type=int, default=3)
    parser.add_argument("--skip-v1", action="store_true")
    parser.add_argument(
        "--no-per-seed", action="store_true", help="omit each seed's own results (spread only)"
    )
    args = parser.parse_args(argv)
    seeds = tuple(range(1001, 1001 + args.seeds))
    arms = tuple(a for a in args.arms.split(",") if a)
    unknown = [a for a in arms if a not in ARMS]
    if unknown:
        parser.error(f"unknown arm(s): {', '.join(unknown)}")
    report = run_evaluation(
        seeds, arms, args.per_cell, args.coverage_seeds, not args.skip_v1,
        keep_per_seed=not args.no_per_seed,
    )  # fmt: skip
    print(render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
