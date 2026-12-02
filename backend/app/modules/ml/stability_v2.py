"""SYNTHETIC stability, sensitivity and scalability experiments on the existing ML detector.

Everything here is computed on SIMULATED data (see ``synthetic_v2``) and fits models in memory
with the existing ``ml_model.train``. Nothing is registered, stored, activated or retrained on its
own findings; the production model, features, thresholds, services and settings are untouched.
No figure here is a real-world accuracy, precision, recall or false-positive rate.

Experiments
- ``model_seed_stability``  same data, different Isolation Forest random seeds
- ``data_seed_stability``   20 independent simulated worlds
- ``training_size``         fewer or more training hosts and windows
- ``contamination``         attack windows hidden in the training data
- ``baseline_shift``        frozen model against shifted benign behaviour
- ``feature_ablation``      drop each feature (the model is refitted on the remaining ones)
- ``alert_cap``             a 200-host population: does the alert cap bind, what does it displace?

    python -m app.modules.ml.stability_v2 [--seeds N] [--cap-seeds N]
"""

import argparse
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import numpy as np

from app.modules.ml import evaluation_v2 as ev
from app.modules.ml import model as ml_model
from app.modules.ml import synthetic_v2 as sv
from app.modules.ml.features import FEATURE_NAMES, WindowFeatures, build_windows, to_matrix

DATA_KIND = "synthetic_v2_stability"
NOTICE = (
    "SYNTHETIC experiments: simulated traffic and attacks written by this project's authors, "
    "scored by the unchanged production model fitted in memory. Not real-world accuracy, "
    "precision, recall or false-positive rates."
)
STABILITY_SEEDS = tuple(range(2001, 2021))  # 20 seeds
MODEL_STABILITY_DATA_SEEDS = 5  # data worlds for the model-seed experiment
MODEL_SEEDS = tuple(range(1, 21))  # 20 Isolation Forest seeds per data world
CAP_SEEDS = tuple(range(1001, 1009))  # 8 seeds for the 200-host experiment
PER_CELL = 4
Matrix = Any

# Cells followed through every experiment: enough to see the shape without 40 columns.
KEY_CELLS: tuple[tuple[str, str], ...] = (
    ("brute_force", "1x"),
    ("password_spray", "1x"),
    ("denied_scan", "1x"),
    ("volume_burst", "1x"),
    ("subtle_blend", "0.75"),
    ("compromised_host", "50%"),
    ("low_and_slow_multiwindow", "10"),
    ("nat_dilution", "1:10"),
    ("shared_account_low_rate", "6"),
)


def cell_name(family: str, level: str) -> str:
    return f"{family}:{level}"


def _r(value: float | None) -> float | None:
    return ev._r(value)


# --- evaluation cache: features computed once per seed ---


@dataclass(slots=True)
class CellData:
    total_windows: int  # every window of the cell's attacks, scored or not
    vectors: Matrix  # feature rows of the scored ones


@dataclass(slots=True)
class SeedCache:
    seed: int
    train: Matrix
    benign: Matrix  # every benign evaluation window that was scored
    cells: dict[str, CellData]


def _vectors(
    data: sv.SyntheticSetV2, keys: set[ev.Key] | None
) -> tuple[list[ev.Key], Matrix, list[WindowFeatures]]:
    now = data.start + (data.windows + 1) * data.window
    built = build_windows(
        data.events, window=data.window, now=now, min_events=ev.MIN_EVENTS, max_windows=10**7
    )
    wins = [w for w in built.windows if keys is None or (w.entity_key, w.window_start) in keys]
    return [(w.entity_key, w.window_start) for w in wins], to_matrix(wins), wins


def eval_set(
    seed: int,
    plan: Sequence[sv.AttackPlan],
    *,
    entities: int = 20,
    hard: int = 0,
    shift: sv.Shift | None = None,
    windows: int = 96,
    incident: sv.Incident | None = None,
    attack_window: int | None = None,
    severity: sv.SeverityMode = "benign_like",
    role: str = "eval",
    day: int = 0,
) -> sv.SyntheticSetV2:
    """One simulated evaluation period. ``role`` names the random streams (so replicates are
    independent) and ``day`` moves the period forward by whole days."""
    base = sv.SplitSetup()
    window = timedelta(seconds=base.window_seconds)
    start = sv.EPOCH + (base.train_windows + day * 96) * window
    return sv.generate_v2(
        seed=seed,
        role=role,
        start=start,
        windows=windows,
        window=window,
        benign_entities=entities,
        ip_prefix="10.2.0",
        plan=plan,
        hard_benign_per_category=hard,
        severity_mode=severity,
        shift=shift,
        incident=incident,
        attack_window=attack_window,
    )


def train_set(
    seed: int, *, entities: int = 20, windows: int = 96, plan: Sequence[sv.AttackPlan] = ()
) -> sv.SyntheticSetV2:
    return sv.generate_v2(
        seed=seed,
        role="train",
        start=sv.EPOCH,
        windows=windows,
        window=timedelta(seconds=900),
        benign_entities=entities,
        ip_prefix="10.1.0",
        plan=plan,
    )


def build_cache(seed: int) -> SeedCache:
    train = ev.training_matrix(train_set(seed))
    benign_set = eval_set(seed, ())
    _keys, benign, _ = _vectors(benign_set, None)
    cells: dict[str, CellData] = {}
    for family, level in KEY_CELLS:
        data = eval_set(seed, (sv.AttackPlan(family, level, PER_CELL),))
        keys = {k for r in data.attacks.values() for k in r.windows}
        _k, vecs, _ = _vectors(data, keys)
        cells[cell_name(family, level)] = CellData(len(keys), vecs)
    return SeedCache(seed, train, benign, cells)


# --- fitting and scoring (existing code, on column subsets) ---


def _mask(m: Matrix, drop: Sequence[int] | None) -> Matrix:
    """Hold the dropped features constant. The production model insists on all 10 columns, and a
    constant feature can never be split on, so this is the same as removing it."""
    if not drop:
        return m
    out = np.array(m, dtype=np.float64, copy=True)
    out[:, list(drop)] = 0.0
    return out


def fit_matrix(
    matrix: Matrix, *, drop: Sequence[int] | None = None, model_seed: int | None = None
) -> ml_model.FittedModel:
    m = _mask(matrix, drop)
    if model_seed is None:
        return ml_model.train(m, min_windows=ev.MIN_TRAINING_WINDOWS)
    return ml_model.train(m, min_windows=ev.MIN_TRAINING_WINDOWS, seed=model_seed)


def _score(fitted: ml_model.FittedModel, m: Matrix, drop: Sequence[int] | None) -> Matrix:
    if len(m) == 0:
        return np.empty(0)
    return ml_model.score(fitted.estimator, _mask(m, drop))


def evaluate_model(
    fitted: ml_model.FittedModel, cache: SeedCache, drop: Sequence[int] | None = None
) -> tuple[dict[str, Any], Matrix]:
    """FPR on typical benign windows and window recall (unscored counted as misses) per cell."""
    thr = fitted.threshold
    bs = _score(fitted, cache.benign, drop)
    recall: dict[str, float | None] = {}
    parts = [bs]
    for name, cell in cache.cells.items():
        sc = _score(fitted, cell.vectors, drop)
        parts.append(sc)
        recall[name] = ev._ratio(float((sc >= thr).sum()), cell.total_windows)
    metrics = {
        "threshold": _r(thr),
        "false_positive_rate": ev._ratio(float((bs >= thr).sum()), len(bs)),
        "recall_by_cell": recall,
    }
    return metrics, np.concatenate(parts)


def _spread_by_cell(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    return {
        name: ev.spread([r["recall_by_cell"][name] for r in rows])
        for name in rows[0]["recall_by_cell"]
    }


def _summary(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    return {
        "threshold": ev.spread([r["threshold"] for r in rows]),
        "false_positive_rate": ev.spread([r["false_positive_rate"] for r in rows]),
        "recall_by_cell": _spread_by_cell(rows),
    }


def _rank(x: Matrix) -> Matrix:
    """Ranks with ties given their average rank (a constant vector gets one rank throughout)."""
    order = np.argsort(x, kind="stable")
    ranks = np.empty(len(x), dtype=np.float64)
    ordered = x[order]
    i = 0
    while i < len(x):
        j = i
        while j + 1 < len(x) and ordered[j + 1] == ordered[i]:
            j += 1
        ranks[order[i : j + 1]] = (i + j) / 2
        i = j + 1
    return ranks


def spearman(a: Matrix, b: Matrix) -> float | None:
    ra, rb = _rank(a), _rank(b)
    if ra.std() == 0 or rb.std() == 0:
        return None
    return float(np.corrcoef(ra, rb)[0, 1])


def jaccard(a: Matrix, b: Matrix) -> float | None:
    union = int((a | b).sum())
    return float((a & b).sum()) / union if union else None


# --- 1. model-seed stability ---


def model_seed_stability(caches: Sequence[SeedCache]) -> dict[str, Any]:
    """Same training data, 20 different Isolation Forest seeds, compared with the shipped seed."""
    rows: list[dict[str, Any]] = []
    rho: list[float | None] = []
    jac: list[float | None] = []
    for cache in caches[:MODEL_STABILITY_DATA_SEEDS]:
        ref = fit_matrix(cache.train)
        ref_metrics, ref_scores = evaluate_model(ref, cache)
        ref_flag = ref_scores >= ref.threshold
        for model_seed in MODEL_SEEDS:
            fitted = fit_matrix(cache.train, model_seed=model_seed)
            metrics, scores = evaluate_model(fitted, cache)
            rows.append({"data_seed": cache.seed, "model_seed": model_seed, **metrics})
            rho.append(spearman(ref_scores, scores))
            jac.append(jaccard(ref_flag, scores >= fitted.threshold))
        _ = ref_metrics
    return {
        "data_worlds": [c.seed for c in caches[:MODEL_STABILITY_DATA_SEEDS]],
        "model_seeds": list(MODEL_SEEDS),
        "fits": len(rows),
        "summary": _summary(rows),
        "score_rank_correlation_with_shipped_seed": ev.spread(rho),
        "flagged_set_jaccard_with_shipped_seed": ev.spread(jac),
        "per_fit": rows,
    }


# --- 2. data-seed stability ---


def data_seed_stability(caches: Sequence[SeedCache]) -> dict[str, Any]:
    rows = []
    for cache in caches:
        metrics, _ = evaluate_model(fit_matrix(cache.train), cache)
        rows.append({"seed": cache.seed, **metrics})
    return {"seeds": [c.seed for c in caches], "summary": _summary(rows), "per_seed": rows}


# --- 3. training size ---

TRAINING_SIZES: tuple[tuple[str, int, int], ...] = (
    ("5 hosts x 1 day", 5, 96),
    ("10 hosts x 1 day", 10, 96),
    ("20 hosts x 6 hours", 20, 24),
    ("20 hosts x 12 hours", 20, 48),
    ("20 hosts x 1 day (shipped protocol)", 20, 96),
    ("20 hosts x 2 days", 20, 192),
    ("20 hosts x 4 days", 20, 384),
    ("50 hosts x 1 day", 50, 96),
)


def training_size(caches: Sequence[SeedCache]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for label, entities, windows in TRAINING_SIZES:
        rows, sizes = [], []
        for cache in caches:
            matrix = ev.training_matrix(train_set(cache.seed, entities=entities, windows=windows))
            sizes.append(len(matrix))
            metrics, _ = evaluate_model(fit_matrix(matrix), cache)
            rows.append({"seed": cache.seed, "training_windows": len(matrix), **metrics})
        out[label] = {
            "hosts": entities,
            "windows_per_host": windows,
            "training_windows": ev.spread(sizes),
            **_summary(rows),
            "per_seed": rows,
        }
    return {"seeds": [c.seed for c in caches], "configurations": out}


# --- 4. training contamination ---

CONTAMINATION = (("0%", 0), ("2%", 10), ("10%", 48))  # attacks per burst family in training
BURST_FAMILIES = ("brute_force", "password_spray", "denied_scan", "volume_burst")


def contamination(caches: Sequence[SeedCache]) -> dict[str, Any]:
    """Attack windows hidden in the training data (stored-event training has no labels)."""
    out: dict[str, Any] = {}
    for label, per_family in CONTAMINATION:
        plan = (
            tuple(sv.AttackPlan(f, "1x", per_family) for f in BURST_FAMILIES) if per_family else ()
        )
        rows = []
        for cache in caches:
            data = train_set(cache.seed, plan=plan)
            end = data.start + data.windows * data.window
            built = build_windows(
                data.events,
                window=data.window,
                now=end,
                min_events=ev.MIN_EVENTS,
                max_windows=10**7,
            )
            attack_keys = {k for r in data.attacks.values() for k in r.windows}
            hidden = sum((w.entity_key, w.window_start) in attack_keys for w in built.windows)
            fitted = fit_matrix(to_matrix(built.windows))
            metrics, _ = evaluate_model(fitted, cache)
            rows.append(
                {
                    "seed": cache.seed,
                    "attack_share_of_training_windows": _r(hidden / len(built.windows)),
                    **metrics,
                }
            )
        out[label] = {
            "nominal_contamination": label,
            "actual_attack_share": ev.spread([r["attack_share_of_training_windows"] for r in rows]),
            **_summary(rows),
            "per_seed": rows,
        }
    return {"seeds": [c.seed for c in caches], "configurations": out}


# --- 5. baseline shifts ---

SHIFT_PLAN = (
    sv.AttackPlan("brute_force", "1x", PER_CELL),
    sv.AttackPlan("password_spray", "1x", PER_CELL),
    sv.AttackPlan("subtle_blend", "0.5", PER_CELL),
    sv.AttackPlan("compromised_host", "50%", PER_CELL),
)
SHIFTS: dict[str, tuple[tuple[str, sv.Shift], ...]] = {
    "volume": (
        ("x0.5", sv.Shift(volume_scale=0.5)),
        ("x1.5", sv.Shift(volume_scale=1.5)),
        ("x3", sv.Shift(volume_scale=3.0)),
    ),
    "failure_rate": (
        ("x2", sv.Shift(fail_scale=2.0)),
        ("x3", sv.Shift(fail_scale=3.0)),
        ("x5", sv.Shift(fail_scale=5.0)),
    ),
    "daily_rhythm": (
        ("peak +3h", sv.Shift(peak_hour=16)),
        ("peak +6h", sv.Shift(peak_hour=19)),
        ("peak +12h", sv.Shift(peak_hour=1)),
    ),
    "new_host_population": (
        ("25% of hosts", sv.Shift(new_population_fraction=0.25)),
        ("50% of hosts", sv.Shift(new_population_fraction=0.5)),
        ("100% of hosts", sv.Shift(new_population_fraction=1.0)),
    ),
}


def shifted_performance(
    fitted: ml_model.FittedModel, seed: int, shift: sv.Shift | None
) -> dict[str, Any]:
    """FPR on shifted benign windows, and recall of attacks injected into the shifted world."""
    data = eval_set(seed, SHIFT_PLAN, shift=shift)
    attack_keys = {k for r in data.attacks.values() for k in r.windows}
    keys, vecs, _ = _vectors(data, None)
    scores = ml_model.score(fitted.estimator, vecs)
    thr = fitted.threshold
    benign = [s for k, s in zip(keys, scores, strict=True) if k not in attack_keys]
    flagged = sum(s >= thr for s in benign)
    days = data.windows * data.window.total_seconds() / 86_400
    recall: dict[str, float | None] = {}
    for family, level in {(r.family, r.level) for r in data.attacks.values()}:
        wins = {
            k
            for r in data.attacks.values()
            if (r.family, r.level) == (family, level)
            for k in r.windows
        }
        hit = sum(s >= thr for k, s in zip(keys, scores, strict=True) if k in wins)
        recall[cell_name(family, level)] = ev._ratio(hit, len(wins))
    return {
        "false_positive_rate": ev._ratio(flagged, len(benign)),
        "flagged_windows_per_100_host_days": ev._ratio(
            100 * flagged, len(data.benign_entities) * days
        ),
        "recall_by_cell": dict(sorted(recall.items())),
    }


def baseline_shift(caches: Sequence[SeedCache]) -> dict[str, Any]:
    models = {c.seed: fit_matrix(c.train) for c in caches}
    configs: list[tuple[str, str, sv.Shift | None]] = [("none", "unshifted", None)] + [
        (kind, label, shift) for kind, items in SHIFTS.items() for label, shift in items
    ]
    out: dict[str, Any] = {}
    for kind, label, shift in configs:
        rows = [
            shifted_performance(models[c.seed], c.seed, shift) | {"seed": c.seed} for c in caches
        ]
        out.setdefault(kind, {})[label] = {
            "false_positive_rate": ev.spread([r["false_positive_rate"] for r in rows]),
            "flagged_windows_per_100_host_days": ev.spread(
                [r["flagged_windows_per_100_host_days"] for r in rows]
            ),
            "recall_by_cell": {
                name: ev.spread([r["recall_by_cell"].get(name) for r in rows])
                for name in sorted(rows[0]["recall_by_cell"])
            },
            "per_seed": rows,
        }
    return {
        "seeds": [c.seed for c in caches],
        "note": "frozen model, never retrained; attacks are injected into the shifted world",
        "shifts": out,
    }


# --- 6. feature ablation ---


def feature_ablation(caches: Sequence[SeedCache]) -> dict[str, Any]:
    """Refit with one feature held constant (= removed); compare with the full model per seed."""
    constant = {
        name: sum(float(c.train[:, i].max() == c.train[:, i].min()) for c in caches)
        for i, name in enumerate(FEATURE_NAMES)
    }
    full_rows = [evaluate_model(fit_matrix(c.train), c)[0] for c in caches]
    out: dict[str, Any] = {}
    for i, name in enumerate(FEATURE_NAMES):
        rows = [evaluate_model(fit_matrix(c.train, drop=[i]), c, [i])[0] for c in caches]
        out[name] = {
            "constant_in_training_for_seeds": int(constant[name]),
            **_summary(rows),
            "fpr_change_vs_full": ev.spread(
                [
                    None
                    if a["false_positive_rate"] is None or b["false_positive_rate"] is None
                    else a["false_positive_rate"] - b["false_positive_rate"]
                    for a, b in zip(rows, full_rows, strict=True)
                ]
            ),
            "recall_change_vs_full_by_cell": {
                cell: ev.spread(
                    [
                        None
                        if a["recall_by_cell"][cell] is None or b["recall_by_cell"][cell] is None
                        else a["recall_by_cell"][cell] - b["recall_by_cell"][cell]
                        for a, b in zip(rows, full_rows, strict=True)
                    ]
                )
                for cell in full_rows[0]["recall_by_cell"]
            },
        }
    return {
        "seeds": [c.seed for c in caches],
        "full_model": _summary(full_rows),
        "without_feature": out,
        "effective_features": [name for name in FEATURE_NAMES if constant[name] < len(caches)],
        "note": "a feature that is constant in training can never be split on, so removing it "
        "changes nothing but the random draws",
    }


# --- 7. alert cap at scale ---

CAP_HOSTS = 200
CAP_HARD_PER_CATEGORY = 2
CAP_ATTACK_COPIES = 2  # MIXED_PLAN twice: 22 attacks
CAP_INCIDENT_WINDOW = 60
CAP_SCENARIOS: tuple[tuple[str, float, bool, sv.SeverityMode], ...] = (
    ("no incident, attacks at random times", 0.0, False, "benign_like"),
    ("credential outage on 10% of hosts, attacks at the same time", 0.10, True, "benign_like"),
    ("credential outage on 25% of hosts, attacks at the same time", 0.25, True, "benign_like"),
    ("credential outage on 50% of hosts, attacks at the same time", 0.50, True, "benign_like"),
    ("credential outage on 100% of hosts, attacks at the same time", 1.0, True, "benign_like"),
    ("credential outage on 25% of hosts, attacks at random times", 0.25, False, "benign_like"),
    (
        "credential outage on 25% of hosts, attack events as in v1 (severity ablation)",
        0.25,
        True,
        "as_v1",
    ),
)


def alert_cap(seeds: Sequence[int] = CAP_SEEDS) -> dict[str, Any]:
    """A 200-host population with a fleet-wide benign incident competing with attacks."""
    plan = tuple(sv.AttackPlan(p.family, p.level, CAP_ATTACK_COPIES) for p in ev.MIXED_PLAN)
    out: dict[str, Any] = {}
    orders: tuple[ev.Order, ...] = ("score", "random", "reverse")
    models = {s: fit_matrix(ev.training_matrix(train_set(s))) for s in seeds}
    rows: dict[str, dict[str, list[dict[str, Any]]]] = {
        sc[0]: {o: [] for o in orders} for sc in CAP_SCENARIOS
    }
    for seed in seeds:
        fitted = models[seed]
        scorer = ev._model_scorer(fitted)
        for name, fraction, coincide, severity in CAP_SCENARIOS:
            incident = (
                sv.Incident("credential_outage", fraction, CAP_INCIDENT_WINDOW)
                if fraction
                else None
            )
            data = eval_set(
                seed,
                plan,
                entities=CAP_HOSTS,
                hard=CAP_HARD_PER_CATEGORY,
                incident=incident,
                attack_window=CAP_INCIDENT_WINDOW if coincide else None,
                severity=severity,
            )
            runs = ev.scored_runs(data.events, data, scorer)
            for order in orders:
                result = ev.replay_runs(runs, data, fitted.threshold, order=order, order_seed=seed)
                rows[name][order].append({"seed": seed, **result})
    keys = (
        "alerts_created",
        "cap_hits",
        "runs_where_the_cap_bound",
        "max_new_candidates_in_one_run",
        "windows_lost_to_cap",
        "attack_windows_lost_to_cap",
        "benign_windows_lost_to_cap",
        "attacks",
        "attacks_flagged",
        "attacks_with_an_alert",
        "attack_alert_delay_runs_median",
        "attack_alert_delay_runs_max",
        "benign_alert_delay_runs_max",
        "attacks_displaced_by_the_cap",
        "benign_alerts_per_100_host_days",
        "median_score_of_windows_lost_to_cap",
        "median_score_of_alerted_windows",
    )
    for name, *_ in CAP_SCENARIOS:
        out[name] = {
            order: {
                **{k: ev.spread([r[k] for r in rows[name][order]]) for k in keys},
                "attacks_displaced_total": sum(
                    r["attacks_displaced_by_the_cap"] for r in rows[name][order]
                ),
                "attacks_flagged_total": sum(r["attacks_flagged"] for r in rows[name][order]),
                "per_seed": rows[name][order],
            }
            for order in orders
        }
    return {
        "label": "SIMULATED scalability experiment: 200 typical hosts plus hard benign hosts",
        "scenario_order": [sc[0] for sc in CAP_SCENARIOS],
        "seeds": list(seeds),
        "cap": ev.MAX_ALERTS_PER_RUN,
        "hosts": CAP_HOSTS,
        "incident_window": CAP_INCIDENT_WINDOW,
        "attacks_per_run_of_the_experiment": len(plan) * CAP_ATTACK_COPIES,
        "orderings": {
            "score": "what the service does (highest score first)",
            "random": "counterfactual, analysis only",
            "reverse": "counterfactual worst case, analysis only",
        },
        "scenarios": out,
    }


# --- top level ---


def run_stability(
    seeds: Sequence[int] = STABILITY_SEEDS, cap_seeds: Sequence[int] = CAP_SEEDS
) -> dict[str, Any]:
    caches = [build_cache(s) for s in seeds]
    return {
        "data_kind": DATA_KIND,
        "notice": NOTICE,
        "claims_not_supported": list(ev.CLAIMS_NOT_SUPPORTED),
        "protocol": {
            "seeds": list(seeds),
            "key_cells": [cell_name(*c) for c in KEY_CELLS],
            "attacks_per_cell_per_seed": PER_CELL,
            "model": "unchanged IsolationForest fitted in memory; shipped threshold rule",
            "recall": "window recall; windows with too few events count as misses",
        },
        "model_seed_stability": model_seed_stability(caches),
        "data_seed_stability": data_seed_stability(caches),
        "training_size": training_size(caches),
        "contamination": contamination(caches),
        "baseline_shift": baseline_shift(caches),
        "feature_ablation": feature_ablation(caches),
        "alert_cap": alert_cap(cap_seeds) if cap_seeds else None,
    }


def render(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Synthetic ML stability experiments")
    parser.add_argument("--seeds", type=int, default=len(STABILITY_SEEDS))
    parser.add_argument("--cap-seeds", type=int, default=len(CAP_SEEDS))
    args = parser.parse_args(argv)
    seeds = tuple(range(2001, 2001 + args.seeds))
    cap_seeds = tuple(range(1001, 1001 + args.cap_seeds))
    print(render(run_stability(seeds, cap_seeds)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
