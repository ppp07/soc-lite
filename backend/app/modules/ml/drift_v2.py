"""SYNTHETIC drift measurement for the existing ML detector (Batch 4, stage 4).

Four label-free signals, each computed and reported on its own:

* ``psi``         Population Stability Index, per feature, training windows against recent ones
* ``ks``          Kolmogorov-Smirnov statistic between training and recent anomaly scores
* ``flag_rate``   share of recent windows over the alert threshold, against the expected 1%
* ``robust``      shift of each feature's median, in units of the model's own robust scale

There is deliberately NO combined drift score. Each signal has its own watch and investigate
level, and each is judged against its own no-shift behaviour.

What these signals are NOT
* They are not a detector of malicious activity: attacks move them too (measured below).
* They are not a measure of model performance: a shift can leave false positives unchanged, and
  a harmful one can be small. The evaluation puts the true (synthetic) false-positive rate next
  to the signals so the difference is visible.
* They never retrain, change a threshold, block anything or touch the production model. This
  module is pure measurement on arrays; the CLI and JSON are the only interface.

Alarm levels come from the no-shift distribution only (95th percentile = watch, 99th =
investigate, over calibration seeds) and are then validated on different seeds. They are never
tuned on the shifted scenarios. They depend on the size of the recent sample (here one day of 20
hosts, about 1,900 windows) and would need recalibrating for another population.

    python -m app.modules.ml.drift_v2 [--seeds N]
"""

import argparse
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import numpy as np

from app.modules.ml import evaluation_v2 as ev
from app.modules.ml import model as ml_model
from app.modules.ml import stability_v2 as st
from app.modules.ml import synthetic_v2 as sv
from app.modules.ml.evaluation import wilson_interval
from app.modules.ml.features import FEATURE_NAMES

DATA_KIND = "synthetic_v2_drift"
NOTICE = (
    "SYNTHETIC drift evaluation: simulated shifts, incidents and attacks written by this "
    "project's authors. Signals describe distribution change, not malicious activity and not "
    "model performance. Not evidence about any real network."
)
BINS = 10
EPS = 1e-4  # floor for empty bins in PSI
EXPECTED_FLAG_RATE = 1 - ml_model.DEFAULT_THRESHOLD_QUANTILE
WATCH_PERCENTILE = 95.0
INVESTIGATE_PERCENTILE = 99.0
CALIBRATION_SEEDS = tuple(range(3001, 3021))  # 20, used ONLY to set alarm levels
VALIDATION_SEEDS = tuple(range(4001, 4021))  # 20 different seeds, used to judge them
REPLICATES = 5  # independent no-shift days per seed
GRADUAL_SEEDS = VALIDATION_SEEDS[:10]
GRADUAL_DAYS = 14
STATUS = ("none", "watch", "investigate")


# --- the four signals (pure) ---


def quantile_edges(baseline: Any, bins: int = BINS) -> Any:
    """Interior bin edges at the baseline's quantiles. A constant feature gets one edge at its
    value, so any recent value above it lands in a bin the baseline never used."""
    values = np.asarray(baseline, dtype=np.float64)
    edges = np.unique(np.quantile(values, np.linspace(0, 1, bins + 1)[1:-1]))
    return edges if len(edges) else np.array([float(values[0])])


def _fractions(values: Any, edges: Any) -> Any:
    idx = np.searchsorted(edges, np.asarray(values, dtype=np.float64), side="left")
    return np.bincount(idx, minlength=len(edges) + 1) / max(len(values), 1)


def psi(baseline: Any, recent: Any, edges: Any | None = None) -> float:
    """Population Stability Index: sum((r - b) * ln(r / b)) over the baseline's quantile bins."""
    e = quantile_edges(baseline) if edges is None else edges
    b = np.maximum(_fractions(baseline, e), EPS)
    r = np.maximum(_fractions(recent, e), EPS)
    return float(np.sum((r - b) * np.log(r / b)))


def ks_statistic(a: Any, b: Any) -> float:
    """Two-sample Kolmogorov-Smirnov D: the largest gap between the two empirical CDFs."""
    xa, xb = np.sort(np.asarray(a, dtype=np.float64)), np.sort(np.asarray(b, dtype=np.float64))
    grid = np.concatenate([xa, xb])
    fa = np.searchsorted(xa, grid, side="right") / len(xa)
    fb = np.searchsorted(xb, grid, side="right") / len(xb)
    return float(np.max(np.abs(fa - fb)))


def flag_rate(
    recent_scores: Any, threshold: float, expected: float = EXPECTED_FLAG_RATE
) -> dict[str, Any]:
    scores = np.asarray(recent_scores, dtype=np.float64)
    flagged = int((scores >= threshold).sum())
    n = len(scores)
    observed = flagged / n if n else None
    return {
        "flagged": flagged,
        "n_recent": n,
        "observed": None if observed is None else round(observed, 4),
        "expected": round(expected, 4),
        "ratio": None if observed is None else round(observed / expected, 4),
        "observed_ci_95": wilson_interval(flagged, n),
    }


def robust_shifts(baseline: ml_model.Baseline, recent: Any) -> dict[str, float]:
    """Each feature's recent median minus the training median, in robust-scale units."""
    med = np.median(np.asarray(recent, dtype=np.float64), axis=0)
    return {
        name: float((med[i] - baseline.median[i]) / baseline.scale[i])
        for i, name in enumerate(FEATURE_NAMES)
    }


# --- one measurement ---


@dataclass(slots=True)
class DriftContext:
    """Everything the baseline side of the comparison needs (one fitted model)."""

    train: Any
    fitted: ml_model.FittedModel
    edges: dict[str, Any]
    can_split: dict[str, bool]  # False: constant in training, the model can never use it


def context_for(seed: int) -> DriftContext:
    train = ev.training_matrix(st.train_set(seed))
    fitted = st.fit_matrix(train)
    return DriftContext(
        train=train,
        fitted=fitted,
        edges={n: quantile_edges(train[:, i]) for i, n in enumerate(FEATURE_NAMES)},
        can_split={
            n: bool(train[:, i].max() > train[:, i].min()) for i, n in enumerate(FEATURE_NAMES)
        },
    )


def measure(ctx: DriftContext, recent: Any, recent_scores: Any) -> dict[str, Any]:
    """All four signals, plus the sample sizes and what each is compared with."""
    return {
        "n_baseline_windows": len(ctx.train),
        "n_recent_windows": len(recent),
        "psi": {
            n: {
                "value": round(psi(ctx.train[:, i], recent[:, i], ctx.edges[n]), 4),
                "model_can_use_this_feature": ctx.can_split[n],
            }
            for i, n in enumerate(FEATURE_NAMES)
        },
        "ks": {
            "statistic": round(ks_statistic(ctx.fitted.training_scores, recent_scores), 4),
            "n_baseline": len(ctx.fitted.training_scores),
            "n_recent": len(recent_scores),
        },
        "flag_rate": flag_rate(recent_scores, ctx.fitted.threshold),
        "robust_median_shift": {
            n: round(v, 4) for n, v in robust_shifts(ctx.fitted.baseline, recent).items()
        },
    }


def flat_signals(m: Mapping[str, Any]) -> dict[str, float]:
    """The same numbers as named scalars, for calibration. Robust shifts are taken as magnitudes."""
    out = {f"psi:{n}": v["value"] for n, v in m["psi"].items()}
    out["ks"] = m["ks"]["statistic"]
    out["flag_rate_ratio"] = m["flag_rate"]["ratio"] or 0.0
    out |= {f"robust:{n}": abs(v) for n, v in m["robust_median_shift"].items()}
    return out


def measure_set(ctx: DriftContext, data: sv.SyntheticSetV2) -> dict[str, Any]:
    _keys, vecs, _wins = st._vectors(data, None)
    return measure(ctx, vecs, ml_model.score(ctx.fitted.estimator, vecs))


# --- alarm levels (from no-shift data only) ---


@dataclass(frozen=True, slots=True)
class Levels:
    watch: dict[str, float]
    investigate: dict[str, float]
    replicates: int

    def status(self, name: str, value: float) -> str:
        """A level must be *exceeded*. Some signals are exactly constant when nothing has changed
        (a median shift of 0, a PSI of 0): their percentile is that constant, and ``>=`` would
        alarm on every quiet day."""
        if value > self.investigate[name]:
            return "investigate"
        return "watch" if value > self.watch[name] else "none"

    def statuses(self, signals: Mapping[str, float]) -> dict[str, str]:
        return {k: self.status(k, v) for k, v in sorted(signals.items())}


def calibrate(per_replicate: Sequence[Mapping[str, float]]) -> Levels:
    names = sorted(per_replicate[0])
    return Levels(
        watch={
            n: float(np.percentile([r[n] for r in per_replicate], WATCH_PERCENTILE)) for n in names
        },
        investigate={
            n: float(np.percentile([r[n] for r in per_replicate], INVESTIGATE_PERCENTILE))
            for n in names
        },
        replicates=len(per_replicate),
    )


def _quiet_replicates(seed: int, ctx: DriftContext, count: int) -> list[dict[str, float]]:
    return [
        flat_signals(measure_set(ctx, st.eval_set(seed, (), role=f"quiet{k}")))
        for k in range(count)
    ]


# --- evaluation ---


def alarm_rates(
    runs: Sequence[Mapping[str, float]], levels: Levels
) -> dict[str, dict[str, float | None]]:
    """Per signal: the share of runs at each level. No signal is combined with another."""
    out: dict[str, dict[str, float | None]] = {}
    for name in sorted(levels.watch):
        statuses = [levels.status(name, r[name]) for r in runs]
        out[name] = {
            "watch_or_higher": ev._ratio(sum(s != "none" for s in statuses), len(statuses)),
            "investigate": ev._ratio(sum(s == "investigate" for s in statuses), len(statuses)),
        }
    return out


def _summarise_signals(runs: Sequence[Mapping[str, float]]) -> dict[str, Any]:
    return {n: ev.spread([r[n] for r in runs]) for n in sorted(runs[0])}


def false_alarms(levels: Levels, contexts: Mapping[int, DriftContext]) -> dict[str, Any]:
    """No-shift behaviour on seeds the alarm levels never saw."""
    runs = [r for s, c in contexts.items() for r in _quiet_replicates(s, c, REPLICATES)]
    rates = alarm_rates(runs, levels)
    psi_runs = [
        any(levels.status(f"psi:{n}", r[f"psi:{n}"]) != "none" for n in FEATURE_NAMES) for r in runs
    ]
    robust_runs = [
        any(levels.status(f"robust:{n}", r[f"robust:{n}"]) != "none" for n in FEATURE_NAMES)
        for r in runs
    ]
    return {
        "seeds": list(contexts),
        "replicates": len(runs),
        "per_signal_alarm_rate": rates,
        "any_psi_feature_alarmed_watch_or_higher": ev._ratio(sum(psi_runs), len(runs)),
        "any_robust_feature_alarmed_watch_or_higher": ev._ratio(sum(robust_runs), len(runs)),
        "note": "levels are the 95th/99th percentile of the calibration seeds, so single signals "
        "should alarm about 5%/1% of the time; watching 10 features at once alarms more "
        "often, which is shown separately and never merged into a score",
        "signal_values": _summarise_signals(runs),
    }


SCENARIO_PLAN = tuple(sv.AttackPlan(p.family, p.level, 1) for p in ev.MIXED_PLAN)


def scenarios() -> dict[str, dict[str, Any]]:
    """What the recent day looks like. ``kind`` says what the change really is."""
    out: dict[str, dict[str, Any]] = {}
    for group, items in st.SHIFTS.items():
        for label, shift in items:
            out[f"{group}: {label}"] = {"kind": "benign behaviour shift", "shift": shift}
    for fraction in (0.25, 0.5, 1.0):
        out[f"deployment burst on {int(fraction * 100)}% of hosts"] = {
            "kind": "benign fleet event",
            "incident": sv.Incident("deployment", fraction, 40, 2),
        }
    for fraction in (0.1, 0.25):
        out[f"credential outage on {int(fraction * 100)}% of hosts"] = {
            "kind": "benign fleet event",
            "incident": sv.Incident("credential_outage", fraction, 40, 1),
        }
    for copies in (1, 3):
        out[f"attacks: {copies * len(SCENARIO_PLAN)} attackers in the day"] = {
            "kind": "malicious activity (no baseline change)",
            "plan": tuple(sv.AttackPlan(p.family, p.level, copies) for p in SCENARIO_PLAN),
        }
    return out


def detection(levels: Levels, contexts: Mapping[int, DriftContext]) -> dict[str, Any]:
    """Signal alarm rates in each scenario, next to the model's true (synthetic) performance."""
    out: dict[str, Any] = {}
    for name, spec in scenarios().items():
        runs, fpr = [], []
        for seed, ctx in contexts.items():
            data = st.eval_set(
                seed,
                spec.get("plan", ()),
                shift=spec.get("shift"),
                incident=spec.get("incident"),
                role="scenario",
            )
            runs.append(flat_signals(measure_set(ctx, data)))
            fpr.append(_benign_fpr(ctx, data))
        out[name] = {
            "kind": spec["kind"],
            "runs": len(runs),
            "alarm_rates": alarm_rates(runs, levels),
            "true_false_positive_rate_on_benign_windows": ev.spread(fpr),
        }
    return out


def _benign_fpr(ctx: DriftContext, data: sv.SyntheticSetV2) -> float | None:
    attack_keys = {k for r in data.attacks.values() for k in r.windows}
    keys, vecs, _ = st._vectors(data, None)
    scores = ml_model.score(ctx.fitted.estimator, vecs)
    benign = [s for k, s in zip(keys, scores, strict=True) if k not in attack_keys]
    return ev._ratio(sum(s >= ctx.fitted.threshold for s in benign), len(benign))


GROWTH = (0.05, 0.10, 0.20)


def gradual(levels: Levels, contexts: Mapping[int, DriftContext]) -> dict[str, Any]:
    """Volume growing every day; when does each signal alarm, and when does the model degrade?

    Day ``d`` is generated as one ordinary day at (1 + g)^(d + 0.5) times the trained volume.
    """
    out: dict[str, Any] = {}
    for g in GROWTH:
        first: dict[str, list[int | None]] = {n: [] for n in sorted(levels.watch)}
        first_watch: dict[str, list[int | None]] = {n: [] for n in sorted(levels.watch)}
        fpr_by_day: list[list[float | None]] = [[] for _ in range(GRADUAL_DAYS)]
        degraded: list[int | None] = []
        for seed, ctx in contexts.items():
            seen: dict[str, int | None] = dict.fromkeys(first, None)
            seen_watch: dict[str, int | None] = dict.fromkeys(first, None)
            base_fpr = _benign_fpr(ctx, st.eval_set(seed, (), role="gradual-ref"))
            degraded_day: int | None = None
            for day in range(1, GRADUAL_DAYS + 1):
                data = st.eval_set(
                    seed,
                    (),
                    shift=sv.Shift(volume_scale=(1 + g) ** (day - 0.5)),
                    role=f"gradual{day}",
                    day=day,
                )
                signals = flat_signals(measure_set(ctx, data))
                fpr = _benign_fpr(ctx, data)
                fpr_by_day[day - 1].append(fpr)
                for n in first:
                    status = levels.status(n, signals[n])
                    if status == "investigate" and seen[n] is None:
                        seen[n] = day
                    if status != "none" and seen_watch[n] is None:
                        seen_watch[n] = day
                if (
                    degraded_day is None
                    and fpr is not None
                    and base_fpr is not None
                    and fpr >= 2 * base_fpr
                ):
                    degraded_day = day
            for n in first:
                first[n].append(seen[n])
                first_watch[n].append(seen_watch[n])
            degraded.append(degraded_day)

        def days(values: list[int | None]) -> dict[str, Any]:
            hit = [v for v in values if v is not None]
            return {
                "seeds_detecting": len(hit),
                "seeds": len(values),
                "median_day": float(np.median(hit)) if hit else None,
                "earliest_day": min(hit) if hit else None,
                "latest_day": max(hit) if hit else None,
            }

        out[f"+{int(g * 100)}% volume per day"] = {
            "first_day_at_investigate": {n: days(v) for n, v in first.items()},
            "first_day_at_watch_or_higher": {n: days(v) for n, v in first_watch.items()},
            "first_day_false_positive_rate_at_least_doubled": days(degraded),
            "false_positive_rate_by_day": [ev.spread(x) for x in fpr_by_day],
        }
    return {"days": GRADUAL_DAYS, "seeds": list(contexts), "growth_per_day": out}


# --- top level ---


def run_drift(
    calibration_seeds: Sequence[int] = CALIBRATION_SEEDS,
    validation_seeds: Sequence[int] = VALIDATION_SEEDS,
    gradual_seeds: Sequence[int] = GRADUAL_SEEDS,
) -> dict[str, Any]:
    cal_ctx = {s: context_for(s) for s in calibration_seeds}
    levels = calibrate([r for s, c in cal_ctx.items() for r in _quiet_replicates(s, c, REPLICATES)])
    val_ctx = {s: context_for(s) for s in validation_seeds}
    return {
        "data_kind": DATA_KIND,
        "notice": NOTICE,
        "claims_not_supported": list(ev.CLAIMS_NOT_SUPPORTED),
        "what_these_signals_are_not": [
            "a detector of malicious activity (attacks move them too; see the attack scenarios)",
            "a measure of model performance (compare with the true false-positive rate shown)",
            "a trigger for anything: no retraining, no threshold change, no production use",
        ],
        "protocol": {
            "calibration_seeds": list(calibration_seeds),
            "validation_seeds": list(validation_seeds),
            "no_shift_replicates_per_seed": REPLICATES,
            "recent_sample": "one simulated day of 20 hosts (about 1,900 windows)",
            "levels": f"watch = {WATCH_PERCENTILE:g}th and investigate = "
            f"{INVESTIGATE_PERCENTILE:g}th percentile of the no-shift calibration "
            "replicates, per signal; never tuned on shifted scenarios",
            "psi_bins": f"{BINS} quantile bins of training windows; empty bins floored at {EPS}",
            "ks_baseline": "training anomaly scores (in-sample), so the no-shift value is not 0",
            "flag_rate_expected": EXPECTED_FLAG_RATE,
        },
        "alarm_levels": {
            "replicates": levels.replicates,
            "watch": {k: round(v, 4) for k, v in sorted(levels.watch.items())},
            "investigate": {k: round(v, 4) for k, v in sorted(levels.investigate.items())},
        },
        "false_alarms_without_drift": false_alarms(levels, val_ctx),
        "detection_scenario_order": list(scenarios()),
        "detection_by_scenario": detection(levels, val_ctx),
        "gradual_drift": gradual(levels, {s: val_ctx[s] for s in gradual_seeds}),
    }


def render(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Synthetic ML drift evaluation")
    parser.add_argument("--seeds", type=int, default=len(VALIDATION_SEEDS))
    args = parser.parse_args(argv)
    validation = tuple(range(4001, 4001 + args.seeds))
    print(render(run_drift(CALIBRATION_SEEDS[: args.seeds], validation, validation[:10])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
