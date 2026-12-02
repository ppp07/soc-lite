# ruff: noqa: E501  (string templating for the Markdown report; wrapping would hurt readability)
"""Final ML evaluation v2 report (Batch 4, stage 5): assemble, compare, render. SYNTHETIC.

Combines the results of ``evaluation_v2`` (scenarios, false positives, v1 reproduction, coverage),
``stability_v2`` (stability, sensitivity, alert cap) and ``drift_v2`` into one machine-readable
JSON and one concise Markdown report generated from it, so the two cannot disagree.

Every figure comes from SIMULATED data written by this project's authors. Nothing here is
accuracy, precision, recall or a false-positive rate on a real network. This module only reads
result files and writes the two report files you name; it has no model, database or network.

    python -m app.modules.ml.report_v2 --main A.json --stability B.json --drift C.json --out DIR
"""

import argparse
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from app.modules.ml import evaluation_v2 as ev
from app.modules.ml import synthetic_v2 as sv
from app.modules.ml.features import FEATURE_NAMES

DATA_KIND = "synthetic_v2_final_report"
NOTICE = (
    "SYNTHETIC evaluation. All traffic, attacks, shifts and incidents were written by this "
    "project's authors and scored by the unchanged production model fitted in memory. Nothing "
    "here is a real-world accuracy, precision, recall or false-positive rate."
)


# --- small formatting helpers ---


def pct(value: float | None, digits: int = 1) -> str:
    return "n/a" if value is None else f"{100 * value:.{digits}f}%"


def num(value: float | None, digits: int = 2) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def rng(spread: dict[str, Any] | None, *, percent: bool = True, digits: int = 1) -> str:
    """``mean (min-max)`` from an across-seed spread."""
    if not spread:
        return "n/a"

    def f(v: float | None) -> str:
        return pct(v, digits) if percent else num(v, digits + 1)

    return f"{f(spread['mean'])} ({f(spread['min'])}-{f(spread['max'])})"


def natural(label: str) -> tuple[Any, ...]:
    """Sort key that reads numbers in a label as numbers ('x1.5' before 'x3', '+3h' before '+12h')."""
    nums = [float(x) for x in re.findall(r"\d+(?:\.\d+)?", label)]
    return (tuple(nums), label)


LIKE_FOR_LIKE_ORDER = (
    "brute_force",
    "password_spray",
    "denied_scan",
    "volume_burst",
    "low_and_slow",
)
SHIFT_ORDER = ("none", "volume", "failure_rate", "daily_rhythm", "new_host_population")


def when(d: dict[str, Any]) -> str:
    """'day 3 (8/10 seeds)', or 'never' when no seed ever reached the level."""
    if d["median_day"] is None:
        return f"never (0/{d['seeds']})"
    return f"day {d['median_day']:g} ({d['seeds_detecting']}/{d['seeds']})"


def table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


# --- v1 versus v2 ---


def compare_v1_v2(main: dict[str, Any]) -> dict[str, Any]:
    """Like-for-like where the two evaluations overlap, and what only v2 can show."""
    v1 = main["arm_A_v1_reproduction"]
    b = main["arms"]["B"]
    cells = b["cells"]

    def window_recall(family: str, level: str) -> float | None:
        value = cells[family][level]["window_recall_incl_unscored"]
        return None if value is None else float(value)

    v1_scen = v1["per_scenario_recall"]
    same = {
        "brute_force": ("brute_force", "1x"),
        "password_spray": ("password_spray", "1x"),
        "denied_scan": ("denied_scan", "1x"),
        "volume_burst": ("volume_burst", "1x"),
    }
    comparable = {
        name: {"v1_recall": v1_scen[name], "v2_window_recall_1x": window_recall(*cell)}
        for name, cell in same.items()
    }
    comparable["low_and_slow"] = {
        "v1_recall": v1_scen["low_and_slow"],
        "v2_closest": "low_and_slow_multiwindow, 5 and 10 events per window",
        "v2_window_recall_5_events": window_recall("low_and_slow_multiwindow", "5"),
        "v2_window_recall_10_events": window_recall("low_and_slow_multiwindow", "10"),
    }
    return {
        "reproduction_of_v1": {
            "all_headline_figures_match_the_documented_ones": v1["all_headline_figures_match"],
            "seed_sweep_matches_the_documented_spread": v1.get("sweep", {}).get(
                "matches_documented"
            ),
        },
        "v1_headline": v1["headline"],
        "v1_projected_precision_by_prevalence": v1["projected_precision_by_prevalence"],
        "v1_attack_prevalence": v1["attack_prevalence"],
        "typical_benign_false_positive_rate": {
            "v1_sweep_seeds_1_to_10": v1.get("sweep", {})
            .get("summary", {})
            .get("false_positive_rate"),
            "v2_arm_B_10_seeds": b["benign_false_positive_rate"],
        },
        "v2_mixed_set": {
            "prevalence": b["mixed_set"]["prevalence"],
            "precision": b["mixed_set"]["precision"],
            "recall_including_unscored": b["mixed_set"]["recall_including_unscored"],
            "precision_projected_at_1pct": b["mixed_set"]["precision_projected_at_prevalence_0.01"],
            "precision_projected_at_0.1pct": b["mixed_set"][
                "precision_projected_at_prevalence_0.001"
            ],
        },
        "like_for_like_scenarios": comparable,
        "what_only_v2_shows": [
            "recall falls off with attack intensity, blend towards benign, attack share and dilution",
            "attacks spread over many windows, and attacks that never reach the minimum event count",
            "structural blind spots of per-source-IP windows (distributed, NAT dilution)",
            "false positives by benign category, including benign traffic that looks like attacks",
            "stability across seeds, training size, contamination and baseline shifts",
            "the alert cap at 200 hosts, and drift signals with their own false-alarm rates",
        ],
        "reading_the_comparison": (
            "v1 and v2 agree where the scenarios overlap (burst families are detected). v2's lower "
            "overall numbers are a harder, broader test, not a worse model: the model and "
            "threshold are the same. v1's precision is quoted at its own 2.3% attack prevalence."
        ),
    }


# --- markdown ---


def _scenarios(arm: dict[str, Any]) -> str:
    rows = []
    for family in sv.FAMILIES:
        for level in family.levels:
            c = arm["cells"][family.name][level]
            auc = c["roc_auc"]
            rows.append(
                [
                    f"{family.name}{' (gap)' if family.gap else ''}",
                    level,
                    pct(c["window_recall_incl_unscored"]),
                    pct(c["attack_recall_attributable"]),
                    pct(c["attack_recall_expected_by_chance_alone"]),
                    pct(c["unscored_share"]),
                    num(auc["mean"], 3) if auc else "n/a",
                ]
            )
    return table(
        [
            "family",
            "level",
            "window recall",
            "attack recall (attributable)",
            "by chance alone",
            "never scored",
            "ROC AUC",
        ],
        rows,
    )


def _false_positives(b: dict[str, Any], c: dict[str, Any]) -> str:
    rows = [
        [
            name,
            pct(v["false_positive_rate"]["mean"] if v["false_positive_rate"] else None, 2),
            f"{v['windows_flagged']}/{v['windows_scored']}",
        ]
        for name, v in c["benign_by_category"].items()
    ]
    return table(
        ["benign category (arm C)", "false-positive rate", "flagged / scored (all seeds)"], rows
    )


def _stability(stab: dict[str, Any]) -> str:
    ms = stab["model_seed_stability"]
    ds = stab["data_seed_stability"]["summary"]
    out = [
        "**Model seed** (same data, 20 forests x 5 data worlds = "
        f"{ms['fits']} fits): threshold {rng(ms['summary']['threshold'], percent=False, digits=3)}; "
        f"rank correlation with the shipped seed {rng(ms['score_rank_correlation_with_shipped_seed'], percent=False, digits=3)}; "
        f"overlap of flagged windows (Jaccard) {rng(ms['flagged_set_jaccard_with_shipped_seed'], percent=False, digits=2)}; "
        f"false-positive rate {rng(ms['summary']['false_positive_rate'], digits=2)}.",
        "",
        f"**Data seed** (20 simulated worlds): typical false-positive rate {rng(ds['false_positive_rate'], digits=2)}; "
        f"threshold {rng(ds['threshold'], percent=False, digits=3)}.",
    ]
    rows = [
        [
            label,
            f"{v['training_windows']['mean']:.0f}",
            rng(v["threshold"], percent=False, digits=3),
            rng(v["false_positive_rate"], digits=2),
            pct(v["recall_by_cell"]["subtle_blend:0.75"]["mean"]),
            pct(v["recall_by_cell"]["compromised_host:50%"]["mean"]),
        ]
        for label, v in sorted(
            stab["training_size"]["configurations"].items(),
            key=lambda kv: (kv[1]["hosts"], kv[1]["windows_per_host"]),
        )
    ]
    out += [
        "",
        "**Training size**",
        table(
            [
                "training data",
                "windows",
                "threshold",
                "false-positive rate",
                "subtle_blend 0.75",
                "compromised 50%",
            ],
            rows,
        ),
    ]
    rows = [
        [
            label,
            rng(v["actual_attack_share"], digits=1),
            rng(v["threshold"], percent=False, digits=3),
            rng(v["false_positive_rate"], digits=2),
            pct(v["recall_by_cell"]["brute_force:1x"]["mean"]),
            pct(v["recall_by_cell"]["subtle_blend:0.75"]["mean"]),
            pct(v["recall_by_cell"]["low_and_slow_multiwindow:10"]["mean"]),
        ]
        for label, v in sorted(
            stab["contamination"]["configurations"].items(), key=lambda kv: natural(kv[0])
        )
    ]
    out += [
        "",
        "**Training contamination** (attack windows hidden in the training data)",
        table(
            [
                "nominal",
                "actual share",
                "threshold",
                "false-positive rate",
                "brute_force 1x",
                "subtle_blend 0.75",
                "low_and_slow 10",
            ],
            rows,
        ),
    ]
    rows = []
    shifts = stab["baseline_shift"]["shifts"]
    for kind in sorted(shifts, key=lambda k: SHIFT_ORDER.index(k) if k in SHIFT_ORDER else 99):
        for label, v in sorted(shifts[kind].items(), key=lambda kv: natural(kv[0])):
            rec = v["recall_by_cell"]
            rows.append(
                [
                    kind,
                    label,
                    rng(v["false_positive_rate"], digits=2),
                    pct(rec["brute_force:1x"]["mean"]),
                    pct(rec["subtle_blend:0.5"]["mean"]),
                    pct(rec["compromised_host:50%"]["mean"]),
                ]
            )
    out += [
        "",
        "**Baseline shift** (frozen model, never retrained)",
        table(
            [
                "shift",
                "magnitude",
                "false-positive rate",
                "brute_force 1x",
                "subtle_blend 0.5",
                "compromised 50%",
            ],
            rows,
        ),
    ]
    fa = stab["feature_ablation"]
    rows = [
        [
            name,
            str(v["constant_in_training_for_seeds"]),
            rng(v["fpr_change_vs_full"], digits=2),
            rng(v["recall_change_vs_full_by_cell"]["subtle_blend:0.75"], digits=1),
        ]
        for name, v in ((n, fa["without_feature"][n]) for n in FEATURE_NAMES)
    ]
    out += [
        "",
        "**Feature ablation** (feature removed; change against the full model)",
        table(
            [
                "feature removed",
                "seeds where constant in training",
                "false-positive-rate change",
                "subtle_blend 0.75 recall change",
            ],
            rows,
        ),
        "",
        f"Effective features (not constant in training): {', '.join(fa['effective_features'])}.",
    ]
    return "\n".join(out)


def _cap(cap: dict[str, Any]) -> str:
    rows = []
    for name in cap["scenario_order"]:
        orders = cap["scenarios"][name]
        s, r, w = orders["score"], orders["random"], orders["reverse"]
        rows.append(
            [
                name,
                rng(s["max_new_candidates_in_one_run"], percent=False, digits=0),
                rng(s["runs_where_the_cap_bound"], percent=False, digits=1),
                f"{s['attacks_displaced_total']}/{s['attacks_flagged_total']}",
                f"{r['attacks_displaced_total']}/{r['attacks_flagged_total']}",
                f"{w['attacks_displaced_total']}/{w['attacks_flagged_total']}",
                num((s["attack_alert_delay_runs_max"] or {}).get("max"), 0)
                if s["attack_alert_delay_runs_max"]
                else "n/a",
                num((w["attack_alert_delay_runs_max"] or {}).get("max"), 0)
                if w["attack_alert_delay_runs_max"]
                else "n/a",
            ]
        )
    return table(
        [
            "scenario",
            "new alerts wanted in one run (mean, range)",
            "runs the cap bound",
            "attacks displaced (service order)",
            "(random order)",
            "(worst-case order)",
            "max attack delay, runs (service)",
            "(worst case)",
        ],
        rows,
    )


def _drift_pending(drift: dict[str, Any]) -> str:
    return "\n".join(
        [
            "**NOT MEASURED (pending).** " + drift["why"],
            "",
            "Implemented and unit-tested:",
            *[f"- {x}" for x in drift["implemented_and_unit_tested"]],
            "",
            "Not measured (no figure is claimed):",
            *[f"- {x}" for x in drift["not_measured"]],
            "",
            f"To complete: `{drift['to_complete']}`, then re-run the report command.",
        ]
    )


def _drift(drift: dict[str, Any]) -> str:
    fa = drift["false_alarms_without_drift"]
    rates = fa["per_signal_alarm_rate"]
    keys = ["ks", "flag_rate_ratio"]
    keys += [f"psi:{n}" for n in FEATURE_NAMES] + [f"robust:{n}" for n in FEATURE_NAMES]
    rows = [[k, pct(rates[k]["watch_or_higher"]), pct(rates[k]["investigate"])] for k in keys]
    out = [
        f"Alarm levels come from {drift['alarm_levels']['replicates']} no-shift replicates "
        f"(seeds {drift['protocol']['calibration_seeds'][0]}-{drift['protocol']['calibration_seeds'][-1]}) "
        "and were judged on different seeds "
        f"({drift['protocol']['validation_seeds'][0]}-{drift['protocol']['validation_seeds'][-1]}, "
        f"{fa['replicates']} replicates).",
        "",
        "**False alarms without drift** (per signal, each judged alone)",
        table(["signal", "watch or higher", "investigate"], rows),
        "",
        f"Any of the 10 PSI features at watch or higher: {pct(fa['any_psi_feature_alarmed_watch_or_higher'])}; "
        f"any of the 10 robust shifts: {pct(fa['any_robust_feature_alarmed_watch_or_higher'])} "
        "(shown separately; never merged into a score).",
    ]
    rows = []
    for name in drift["detection_scenario_order"]:
        v = drift["detection_by_scenario"][name]
        alarming = [k for k, r in v["alarm_rates"].items() if (r["investigate"] or 0) >= 0.5]
        rows.append(
            [
                name,
                v["kind"],
                rng(v["true_false_positive_rate_on_benign_windows"], digits=2),
                ", ".join(alarming) or "none",
            ]
        )
    out += [
        "",
        "**Detection by scenario** (signals at *investigate* in at least half of the 20 runs)",
        table(
            ["scenario", "what it really is", "true false-positive rate", "signals alarming"], rows
        ),
    ]
    rows = []
    growth_items = sorted(
        drift["gradual_drift"]["growth_per_day"].items(), key=lambda kv: natural(kv[0])
    )
    for growth, v in growth_items:
        deg = v["first_day_false_positive_rate_at_least_doubled"]
        row = [growth, when(deg)]
        for sig in ("ks", "flag_rate_ratio", "psi:event_count", "robust:event_count"):
            d = v["first_day_at_investigate"][sig]
            row.append(when(d))
        rows.append(row)
    out += [
        "",
        "**Gradual drift**: median day each signal first reached *investigate* "
        "(seeds detecting / seeds), and the day the true false-positive rate first doubled",
        table(
            [
                "growth",
                "FPR doubled",
                "ks",
                "flag_rate_ratio",
                "psi:event_count",
                "robust:event_count",
            ],
            rows,
        ),
    ]
    return "\n".join(out)


def _coverage(main: dict[str, Any]) -> str:
    cov = main["coverage_matrix"]
    rows = []
    for family in sv.FAMILIES:
        for level in family.levels:
            c = cov["cells"][family.name][level]
            rows.append(
                [
                    family.name,
                    level,
                    pct(c["rules_enabled_by_default"], 0),
                    pct(c["ml_advisory"], 0),
                    pct(c["active_rules_or_ml"], 0),
                    pct(c["rules_disabled_by_default_analytical"], 0),
                    pct(c["none"], 0),
                ]
            )
    return "\n".join(
        [
            cov["meaning"],
            "",
            table(
                [
                    "family",
                    "level",
                    "enabled rules",
                    "ML (advisory)",
                    "enabled rules or ML",
                    "disabled long-horizon rules (analytical)",
                    "nothing",
                ],
                rows,
            ),
        ]
    )


BLIND_SPOTS = (
    (
        "distributed attack (10-100 IPs, 1-3 events each)",
        "per-IP windows hold too few events to be "
        "scored at all: every window is a miss, at every level",
    ),
    (
        "NAT dilution beyond 1:1",
        "recall collapses between 1:1 and 1:10 legitimate events per attack event",
    ),
    ("2 events per window over a day", "windows below the 5-event minimum are never scored"),
    (
        "small attack share on a busy host",
        "compromised-host recall is 10% at a 5% share, 2.5% at 20%",
    ),
    ("shared account across hosts", "weak signal only; the model has no per-account view"),
    ("benign look-alikes", "retry storms and vulnerability scans are flagged every time"),
)


def render_markdown(results: dict[str, Any]) -> str:
    main, stab, drift = results["evaluation_v2"], results["stability"], results["drift"]
    cmp = results["v1_vs_v2"]
    b, c = main["arms"]["B"], main["arms"]["C"]
    mixed = cmp["v2_mixed_set"]
    lines = [
        "# ML evaluation v2: final report (SYNTHETIC)",
        "",
        f"> {NOTICE}",
        "",
        "**Not supported by this evaluation:** " + "; ".join(results["claims_not_supported"]) + ".",
        "",
        "Scope: the existing Isolation Forest, features, thresholds and services are unchanged. "
        "Models are fitted in memory only; nothing is registered, activated or retrained, and "
        "nothing writes to a database or the network.",
        "",
        "## 1. v1 versus v2",
        "",
        f"v1 reproduction: headline figures match the documented ones = "
        f"{cmp['reproduction_of_v1']['all_headline_figures_match_the_documented_ones']}; "
        f"seeds 1-10 sweep matches = {cmp['reproduction_of_v1']['seed_sweep_matches_the_documented_spread']}.",
        "",
        table(
            ["", "v1 (documented protocol)", "v2 (arm B, 10 seeds)"],
            [
                [
                    "typical benign false-positive rate",
                    f"{pct(cmp['typical_benign_false_positive_rate']['v1_sweep_seeds_1_to_10']['mean'], 2)} "
                    f"({pct(cmp['typical_benign_false_positive_rate']['v1_sweep_seeds_1_to_10']['min'], 2)}"
                    f"-{pct(cmp['typical_benign_false_positive_rate']['v1_sweep_seeds_1_to_10']['max'], 2)})",
                    rng(cmp["typical_benign_false_positive_rate"]["v2_arm_B_10_seeds"], digits=2),
                ],
                [
                    "attack prevalence of the set",
                    pct(cmp["v1_attack_prevalence"]),
                    pct(mixed["prevalence"]["mean"]),
                ],
                [
                    "precision at that prevalence",
                    pct(cmp["v1_headline"]["precision"]),
                    pct(mixed["precision"]["mean"]),
                ],
                [
                    "precision projected to 1% prevalence",
                    pct(cmp["v1_projected_precision_by_prevalence"].get("0.01")),
                    pct(mixed["precision_projected_at_1pct"]["mean"]),
                ],
                [
                    "precision projected to 0.1% prevalence",
                    pct(cmp["v1_projected_precision_by_prevalence"].get("0.001")),
                    pct(mixed["precision_projected_at_0.1pct"]["mean"]),
                ],
                [
                    "recall",
                    pct(cmp["v1_headline"]["recall"]),
                    f"{pct(mixed['recall_including_unscored']['mean'])} (all windows, unscored = miss)",
                ],
            ],
        ),
        "",
        cmp["reading_the_comparison"],
        "",
        table(
            ["scenario", "v1 recall", "v2 window recall (same scenario)"],
            [
                [
                    k,
                    pct(v["v1_recall"]),
                    pct(v.get("v2_window_recall_1x", v.get("v2_window_recall_10_events"))),
                ]
                for k, v in ((n, cmp["like_for_like_scenarios"][n]) for n in LIKE_FOR_LIKE_ORDER)
            ],
        ),
        "",
        "## 2. Per-scenario results (arm B, window recall, 10 seeds x 4 attacks per cell)",
        "",
        "Window recall counts windows too small to score as misses. 'Attack recall' is shown with "
        "what chance alone would give, because an attack spanning many windows is 'detected' by "
        "any one false positive.",
        "",
        _scenarios(b),
        "",
        "## 3. False positives",
        "",
        f"Typical benign false-positive rate: {rng(b['benign_false_positive_rate'], digits=2)} "
        f"(arm B), {rng(c['benign_false_positive_rate'], digits=2)} (arm C, with hard benign traffic).",
        "",
        _false_positives(b, c),
        "",
        "Production-like replay (alert cap, merging, one-hour re-score): benign alerts per 100 "
        f"host-days {rng(b['production_like_runs']['benign_alerts_per_100_host_days'], percent=False, digits=0)} "
        f"(arm B), {rng(c['production_like_runs']['benign_alerts_per_100_host_days'], percent=False, digits=0)} (arm C).",
        "",
        "## 4. Structural blind spots (measured)",
        "",
        table(["blind spot", "what happens"], [list(x) for x in BLIND_SPOTS]),
        "",
        "`high_severity_ratio` is constant 0 in every benign training set, so the forest can never "
        "split on it: giving attack events High severity changes nothing (arm B_as_v1 is "
        "identical to arm B).",
        "",
        "## 5. Stability and sensitivity",
        "",
        _stability(stab),
        "",
        "## 6. Alert cap at 200 hosts (SIMULATED scalability experiment)",
        "",
        "Cap 25 new alerts per run; a benign fleet incident competes with 22 attacks in the same "
        "window. Counterfactual orderings are analysis only.",
        "",
        _cap(stab["alert_cap"]),
        "",
        "## 7. Drift signals (reported independently; no combined score)",
        "",
        _drift_pending(drift) if drift.get("status") == "pending" else _drift(drift),
        "",
        "## 8. Coverage: rules versus ML (3 seeds, analytical)",
        "",
        _coverage(main),
        "",
        "## 9. Limitations",
        "",
        "- Generator and model features are both authored here; burst families are easy by design.",
        "- Per-cell samples are small (40 attacks per cell); percentiles over 10 seeds are interpolated.",
        "- Drift alarm levels depend on the recent sample size (one day of 20 hosts) and need "
        "recalibration for another population; they are validated on simulated shifts only.",
        "- The model groups by source IP only; fixing that needs a model change (out of scope).",
        "- Nothing here measures real attackers, real traffic or analyst workload.",
        "",
    ]
    return "\n".join(lines)


# --- assembly ---


DRIFT_PENDING: dict[str, Any] = {
    "status": "pending",
    "measured": False,
    "implemented_and_unit_tested": [
        "PSI per feature, KS on anomaly scores, flag-rate ratio, robust feature median shift",
        "alarm levels from no-shift calibration seeds only, judged on different seeds",
        "scenario catalogue: benign behaviour shifts, benign fleet events, attacks, gradual growth",
    ],
    "not_measured": [
        "no-drift false-alarm rates per signal on the validation seeds",
        "detection rates per signal under each shift, fleet event and attack scenario",
        "time to detect gradual drift",
    ],
    "why": (
        "The evaluation run was stopped before it finished. An earlier, complete run was "
        "discarded: it exposed a flaw (alarm levels were met instead of exceeded, so signals that "
        "are exactly constant without drift alarmed on every quiet day). The flaw is fixed and "
        "regression-tested, but the corrected evaluation was not completed, so no drift "
        "false-alarm, detection or time-to-detect figure is reported."
    ),
    "to_complete": "python -m app.modules.ml.drift_v2 > drift.json   (about 12 minutes)",
}


def build_results(
    main: dict[str, Any], stab: dict[str, Any], drift: dict[str, Any] | None
) -> dict[str, Any]:
    return {
        "data_kind": DATA_KIND,
        "notice": NOTICE,
        "claims_not_supported": list(ev.CLAIMS_NOT_SUPPORTED),
        "v1_vs_v2": compare_v1_v2(main),
        "evaluation_v2": main,
        "stability": stab,
        "drift": drift if drift is not None else DRIFT_PENDING,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Assemble the final synthetic ML evaluation report"
    )
    parser.add_argument("--main", required=True, type=Path, help="evaluation_v2 JSON")
    parser.add_argument("--stability", required=True, type=Path, help="stability_v2 JSON")
    parser.add_argument("--drift", type=Path, help="drift_v2 JSON (omit: marked pending)")
    parser.add_argument(
        "--out", required=True, type=Path, help="directory for results.json and report.md"
    )
    args = parser.parse_args(argv)
    results = build_results(
        json.loads(args.main.read_text()),
        json.loads(args.stability.read_text()),
        json.loads(args.drift.read_text()) if args.drift else None,
    )
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "results.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
    (args.out / "report.md").write_text(render_markdown(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
