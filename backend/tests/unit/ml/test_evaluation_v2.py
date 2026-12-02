"""Stage 2 of ML evaluation v2: the harness, metrics and report (all SYNTHETIC).

Checks the metric logic on hand-built cases with known answers, the production-like run
simulation, determinism across processes and hash seeds, the v1 reproduction, the synthetic
labelling of every report, and the isolation of the harness from production behaviour.
"""

import ast
import json
import os
import re
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from app.modules.ml import evaluation_v2 as ev
from app.modules.ml import synthetic_v2 as sv

WINDOW = timedelta(seconds=900)
TINY = sv.SplitSetup(train_windows=48, train_entities=10, eval_windows=48, eval_entities=6)


def scored(entries: dict[tuple[str, int], float]) -> dict[ev.Key, ev.Scored]:
    return {
        (entity, sv.EPOCH + i * WINDOW): ev.Scored(
            s, 10, sv.EPOCH + i * WINDOW, sv.EPOCH + i * WINDOW
        )
        for (entity, i), s in entries.items()
    }


def record(
    attack_id: str, entity: str, indices: list[int], family: str = "brute_force"
) -> sv.AttackRecord:
    return sv.AttackRecord(
        attack_id, family, "1x", (entity,), tuple((entity, sv.EPOCH + i * WINDOW) for i in indices)
    )


# --- statistics ---


def test_spread_leaves_undefined_values_out_and_reports_the_seed_count() -> None:
    assert ev.spread([None, None]) is None
    assert ev.spread([]) is None
    out = ev.spread([0.0, 1.0, None, 0.5])
    assert out is not None
    assert out["n_seeds"] == 3
    assert (out["min"], out["mean"], out["max"]) == (0.0, 0.5, 1.0)
    assert out["p2_5"] == pytest.approx(np.percentile([0.0, 0.5, 1.0], 2.5), abs=1e-4)


# --- per-cell counts ---


def test_unscored_attack_windows_are_misses_not_dropped() -> None:
    recs = [record("a", "ip:1", [0, 1, 2])]
    s = scored({("ip:1", 0): 0.9})  # windows 1 and 2 never got a score (too few events)
    c = ev.cell_counts(recs, s, 0.5, WINDOW)
    assert (c["windows"], c["windows_scored"], c["windows_unscored"]) == (3, 1, 2)
    assert c["windows_flagged"] == 1
    assert c["attacks_detected"] == 1
    assert c["attacks_never_scored"] == 0


def test_an_attack_with_no_scored_window_is_counted_as_never_scored_and_missed() -> None:
    c = ev.cell_counts([record("a", "ip:1", [0, 1])], {}, 0.5, WINDOW)
    assert c["attacks_never_scored"] == 1
    assert c["attacks_detected"] == 0
    assert c["windows_unscored"] == 2


def test_first_flag_delay_counts_windows_from_the_first_attack_window() -> None:
    recs = [record("a", "ip:1", [0, 1, 2, 3])]
    s = scored({("ip:1", 0): 0.1, ("ip:1", 1): 0.1, ("ip:1", 2): 0.9, ("ip:1", 3): 0.9})
    assert ev.cell_counts(recs, s, 0.5, WINDOW)["first_flag_delay_windows"] == [2]


def test_flags_that_also_happen_without_the_attack_are_not_attributed_to_it() -> None:
    recs = [record("a", "ip:1", [0, 1])]
    s = scored({("ip:1", 0): 0.9, ("ip:1", 1): 0.1})
    flagged_anyway = frozenset({("ip:1", sv.EPOCH)})
    c = ev.cell_counts(recs, s, 0.5, WINDOW, benign_flagged=flagged_anyway)
    assert c["attacks_detected"] == 1
    assert c["attacks_detected_attributable"] == 0
    assert c["windows_flagged_without_attack_too"] == 1


def test_chance_expectation_follows_the_false_positive_rate_and_window_count() -> None:
    recs = [record("a", "ip:1", list(range(10)))]
    s = scored({("ip:1", i): 0.1 for i in range(10)})
    c = ev.cell_counts(recs, s, 0.5, WINDOW, benign_fpr=0.1)
    assert c["chance_expected_detected"] == pytest.approx(1 - 0.9**10, abs=1e-4)
    none = ev.cell_counts(recs, s, 0.5, WINDOW, benign_fpr=0.0)
    assert none["chance_expected_detected"] == 0.0


def test_ranking_metrics_are_perfect_for_separated_scores_and_null_without_scores() -> None:
    attack_keys = {("ip:a", sv.EPOCH + i * WINDOW) for i in range(3)}
    s = scored({("ip:a", i): 0.9 for i in range(3)})
    benign = scored({("ip:b", i): 0.1 for i in range(20)})
    r = ev.cell_ranking(attack_keys, s, benign, 0.5)
    assert r["roc_auc"] == 1.0
    assert r["precision_vs_benign"] == 1.0
    assert r["prevalence"] == pytest.approx(3 / 23, abs=1e-4)
    empty = ev.cell_ranking(attack_keys, {}, benign, 0.5)
    assert empty["roc_auc"] is None
    assert empty["precision_vs_benign"] is None  # undefined is null, never 0


def test_a_benign_window_inside_an_attack_is_not_also_counted_as_benign() -> None:
    key = ("ip:h", sv.EPOCH)
    attack_keys = {key}
    s = {key: ev.Scored(0.9, 10, sv.EPOCH, sv.EPOCH)}
    benign = {key: ev.Scored(0.1, 10, sv.EPOCH, sv.EPOCH), **scored({("ip:x", 1): 0.1})}
    r = ev.cell_ranking(attack_keys, s, benign, 0.5)
    assert r["prevalence"] == pytest.approx(1 / 2, abs=1e-4)  # only ip:x remains a negative


# --- benign breakdown ---


def test_benign_breakdown_splits_false_positives_by_category() -> None:
    data = sv.generate_v2(
        seed=1, role="eval", start=sv.EPOCH, windows=12, window=WINDOW, benign_entities=3,
        ip_prefix="10.2.0", hard_benign_per_category=1,
    )  # fmt: skip
    flag_hard = {
        k: ev.Scored(0.9 if data.label_of(*k).category == "retry_storm" else 0.1, 10, k[1], k[1])
        for k in {(f"ip:{e.source_ip}", sv.EPOCH + int((e.timestamp - sv.EPOCH) / WINDOW) * WINDOW)
                  for e in data.events}
    }  # fmt: skip
    out = ev.benign_breakdown(data, flag_hard, 0.5)
    cats = out["categories"]
    assert cats["retry_storm"]["false_positive_rate"] == 1.0
    assert cats["typical"]["windows_flagged"] == 0
    assert set(cats) >= {"typical", *sv.HARD_CATEGORIES}
    days = 12 * 900 / 86_400
    assert out["flagged_windows_per_100_host_days"] == pytest.approx(
        100 * out["windows_flagged"] / (len(data.benign_entities) * days), abs=1e-3
    )


# --- production-like runs ---


def make_events() -> sv.SyntheticSetV2:
    return sv.generate_v2(
        seed=2, role="eval", start=sv.EPOCH, windows=16, window=WINDOW, benign_entities=4,
        ip_prefix="10.2.0",
    )  # fmt: skip


def only(ip: str) -> Any:
    def scorer(windows: list[Any]) -> list[float]:
        return [1.0 if w.entity_key == f"ip:{ip}" else 0.0 for w in windows]

    return scorer


def test_flagged_windows_of_one_source_merge_into_alerts_instead_of_multiplying() -> None:
    data = make_events()
    out = ev.simulate_production_runs(data.events, data, only("10.2.0.1"), 0.5)
    # Windows close together in event time merge (an update, not a new alert); a quiet gap of more
    # than one window starts a new alert, exactly as the real merge rule does.
    assert out["windows_merged_into_existing_alert"] > 0
    assert out["alerts_created"] < out["flagged_windows"]
    assert (
        out["alerts_created"] + out["windows_merged_into_existing_alert"] == out["flagged_windows"]
    )
    assert out["windows_lost_to_cap"] == 0


def test_the_cap_limits_new_alerts_per_run_and_reports_what_it_dropped() -> None:
    data = make_events()

    def everything(windows: list[Any]) -> list[float]:
        return [1.0 + i / 1000 for i, _ in enumerate(windows)]

    # Four sources flag in the same runs, so a cap of 1 forces them to compete.
    capped = ev.simulate_production_runs(data.events, data, everything, 0.5, cap=1)
    free = ev.simulate_production_runs(data.events, data, everything, 0.5, cap=500)
    assert capped["cap_hits"] > 0
    assert capped["alerts_created"] <= free["alerts_created"]
    assert free["windows_lost_to_cap"] == 0
    assert (
        capped["alerts_created"] + capped["windows_merged_into_existing_alert"]
        <= capped["flagged_windows"]
    )


def test_attacks_are_credited_only_when_one_of_their_windows_has_an_alert() -> None:
    data = sv.generate_v2(
        seed=2, role="eval", start=sv.EPOCH, windows=16, window=WINDOW, benign_entities=4,
        ip_prefix="10.2.0", plan=(sv.AttackPlan("brute_force", "1x", 2),),
    )  # fmt: skip
    victim = next(iter(data.attacks.values())).entities[0].removeprefix("ip:")
    out = ev.simulate_production_runs(data.events, data, only(victim), 0.5)
    assert out["attacks"] == 2
    assert out["attacks_with_an_alert"] == 1
    assert out["benign_alerts_created"] == 0


# --- end to end on a tiny setup ---


@pytest.fixture(scope="module")
def tiny_run() -> dict[str, Any]:
    return ev.run_seed(7, ev.ARMS["C"], per_cell=1, setup=TINY)


def test_a_seed_reports_every_family_and_level_and_benign_category(
    tiny_run: dict[str, Any],
) -> None:
    for family in sv.FAMILIES:
        assert set(tiny_run["cells"][family.name]) == set(family.levels)
    assert set(tiny_run["benign"]["categories"]) >= {"typical", *sv.HARD_CATEGORIES}
    assert tiny_run["training_windows"] >= ev.MIN_TRAINING_WINDOWS
    assert tiny_run["mixed"]["recall_including_unscored"] is not None


def test_distributed_attacks_are_almost_entirely_unscored(tiny_run: dict[str, Any]) -> None:
    for level in sv.FAMILIES_BY_NAME["distributed"].levels:
        cell = tiny_run["cells"]["distributed"][level]
        assert cell["windows_unscored"] >= 0.7 * cell["windows"]  # the structural gap, measured


def test_host_based_families_are_exactly_those_that_attack_the_benign_hosts() -> None:
    data = sv.generate_v2(
        seed=1, role="eval", start=sv.EPOCH, windows=96, window=WINDOW, benign_entities=15,
        ip_prefix="10.2.0", plan=sv.plan_for(1),
    )  # fmt: skip
    on_hosts = {r.family for r in data.attacks.values() if set(r.entities) & data.benign_entities}
    assert on_hosts == set(ev.HOST_BASED)


def test_levels_of_a_host_based_family_never_share_a_generated_set() -> None:
    family = sv.FAMILIES_BY_NAME["shared_account_low_rate"]
    groups = ev.cell_groups(family, 2)
    assert [lv for lv, _ in groups] == [(level,) for level in family.levels]
    other = ev.cell_groups(sv.FAMILIES_BY_NAME["brute_force"], 2)
    assert len(other) == 1
    assert other[0][0] == sv.FAMILIES_BY_NAME["brute_force"].levels


def test_a_shared_account_cell_holds_only_its_own_attack(tiny_run: dict[str, Any]) -> None:
    # 6 benign hosts x 24 windows, one attack per level: no window is claimed by another level.
    for level in sv.FAMILIES_BY_NAME["shared_account_low_rate"].levels:
        assert tiny_run["cells"]["shared_account_low_rate"][level]["windows"] == 6 * 24


def test_the_mixed_set_is_one_attack_per_family_at_its_middle_level(
    tiny_run: dict[str, Any],
) -> None:
    assert tiny_run["production_like_runs"]["attacks"] == len(sv.FAMILIES)
    assert [p.family for p in ev.MIXED_PLAN] == [f.name for f in sv.FAMILIES]
    assert all(p.count == 1 for p in ev.MIXED_PLAN)


def test_features_that_are_constant_in_training_are_reported(tiny_run: dict[str, Any]) -> None:
    # No benign window carries a High event, so the model can never split on this feature,
    # whatever severity the attack events are given.
    assert "high_severity_ratio" in tiny_run["constant_training_features"]


def test_a_seed_is_reproducible(tiny_run: dict[str, Any]) -> None:
    again = ev.run_seed(7, ev.ARMS["C"], per_cell=1, setup=TINY)
    assert json.dumps(again, sort_keys=True) == json.dumps(tiny_run, sort_keys=True)


def test_the_report_is_labelled_synthetic_throughout() -> None:
    report = ev.run_evaluation((7, 8), ("B",), per_cell=1, coverage_seeds=1, include_v1=False,
                               setup=TINY)  # fmt: skip
    assert report["data_kind"] == "synthetic_v2_evaluation"
    assert "SYNTHETIC" in report["notice"]
    assert any("real-world" in c for c in report["claims_not_supported"])
    assert "registered but OFF" in report["coverage_matrix"]["meaning"].replace(
        "registered, but OFF", "registered but OFF"
    )

    def keys(node: Any) -> list[str]:
        if isinstance(node, dict):
            return [str(k) for k in node] + [x for v in node.values() for x in keys(v)]
        if isinstance(node, list):
            return [x for v in node for x in keys(v)]
        return []

    assert not [k for k in keys(report) if "accuracy" in k.lower()]
    cell = report["arms"]["B"]["cells"]["brute_force"]["1x"]
    for field in ("attack_recall_any_window", "attack_recall_attributable",
                  "attack_recall_expected_by_chance_alone", "unscored_share"):  # fmt: skip
        assert field in cell
    assert report["arms"]["B"]["mixed_set"]["precision"]["n_seeds"] >= 1
    json.dumps(report)


def test_coverage_separates_enabled_rules_from_disabled_ones_and_ml() -> None:
    report = ev.run_evaluation((7,), ("B",), per_cell=1, coverage_seeds=1, include_v1=False,
                               setup=TINY)  # fmt: skip
    cell = report["coverage_matrix"]["cells"]["password_spray"]["1x"]
    assert set(cell) == {"attacks", "rules_enabled_by_default",
                         "rules_disabled_by_default_analytical", "ml_advisory",
                         "active_rules_or_ml", "none"}  # fmt: skip
    assert "analysis only" in report["coverage_matrix"]["meaning"]


def test_results_are_identical_across_processes_and_hash_seeds() -> None:
    code = (
        "import json;from app.modules.ml import evaluation_v2 as e, synthetic_v2 as s;"
        "t=s.SplitSetup(train_windows=48,train_entities=10,eval_windows=48,eval_entities=6);"
        "print(e.render(e.run_evaluation((7,),('C',),1,0,False,t)))"
    )
    outputs = []
    for hash_seed in ("1", "2"):
        env = {**os.environ, "PYTHONHASHSEED": hash_seed}
        done = subprocess.run(  # noqa: S603 - fixed argv, no shell, no user input
            [sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True
        )
        outputs.append(done.stdout)
    assert outputs[0] == outputs[1]


# --- arm A: v1 reproducibility ---


def test_v1_headline_reproduces_the_documented_figures() -> None:
    out = ev.v1_reproduction(sweep_seeds=())
    assert out["all_headline_figures_match"], out["matches_documented_headline"]
    assert out["headline"]["true_positives"] == 37
    assert out["per_scenario_recall"]["low_and_slow"] == 0.5


def test_v1_seed_sweep_reproduces_the_documented_spread() -> None:
    out = ev.v1_reproduction()
    assert out["sweep"]["matches_documented"], out["sweep"]["summary"]


# --- isolation ---


def test_the_harness_reads_only_and_cannot_reach_production_state() -> None:
    source = Path(ev.__file__).read_text()
    imported: set[str] = set()
    plain: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module:
            imported.update(f"{node.module}.{a.name}" for a in node.names)
            plain.add(node.module)
        elif isinstance(node, ast.Import):
            plain.update(a.name for a in node.names)
    assert {m for m in imported if m.startswith("app.")} == {
        "app.modules.detection.normalization.NormalizedEvent",
        "app.modules.detection.rules.ALL_RULES",
        "app.modules.detection.rules.base.RuleSkipped",
        "app.modules.ml.model",
        "app.modules.ml.synthetic_v2",
        "app.modules.ml.evaluation.EvaluationSetup",
        "app.modules.ml.evaluation.classification_metrics",
        "app.modules.ml.evaluation.run_synthetic_evaluation",
        "app.modules.ml.evaluation.seed_sweep",
        "app.modules.ml.evaluation.wilson_interval",
        "app.modules.ml.features.FEATURE_NAMES",
        "app.modules.ml.features.WindowFeatures",
        "app.modules.ml.features.build_windows",
        "app.modules.ml.features.to_matrix",
    }
    assert not plain & {"pymongo", "socket", "http", "urllib", "httpx", "requests", "subprocess"}
    for forbidden in (
        "ModelStore", "train_synthetic", "train_from_stored", "MlRepository", "get_settings",
    ):  # fmt: skip
        assert forbidden not in source
    # The only model operations used are fit-in-memory and score.
    assert set(re.findall(r"ml_model\.(\w+)", source)) == {"FittedModel", "train", "score"}


# --- the cap: delay, displacement and ordering (Stage 3) ---


def cap_scene() -> tuple[sv.SyntheticSetV2, str, str]:
    data = sv.generate_v2(
        seed=2, role="eval", start=sv.EPOCH, windows=64, window=WINDOW, benign_entities=4,
        ip_prefix="10.2.0", plan=(sv.AttackPlan("brute_force", "1x", 1),), attack_window=52,
    )  # fmt: skip
    attacker = next(iter(data.attacks.values())).entities[0]
    return data, attacker, "ip:10.2.0.1"


def scorer_for(attacker: str, benign: str, when: Any) -> Any:
    def scorer(windows: list[Any]) -> list[float]:
        out = []
        for w in windows:
            if w.window_start != when:
                out.append(0.0)
            elif w.entity_key == benign:
                out.append(0.9)
            elif w.entity_key == attacker:
                out.append(0.6)
            else:
                out.append(0.0)
        return out

    return scorer


def test_a_window_the_cap_pushes_back_is_delayed_while_it_is_still_in_the_lookback() -> None:
    data, attacker, benign = cap_scene()
    when = sv.EPOCH + 52 * WINDOW
    runs = ev.scored_runs(data.events, data, scorer_for(attacker, benign, when))
    out = ev.replay_runs(runs, data, 0.5, cap=1)
    assert out["runs_where_the_cap_bound"] >= 1
    assert out["windows_lost_to_cap"] == 0  # both were alerted eventually
    assert out["attack_alert_delay_runs_max"] == 1  # the lower-scored attack waited one run
    assert out["benign_alert_delay_runs_max"] == 0
    assert out["attacks_displaced_by_the_cap"] == 0


def test_without_a_lookback_to_retry_in_the_cap_displaces_the_lower_scored_alert() -> None:
    data, attacker, benign = cap_scene()
    when = sv.EPOCH + 52 * WINDOW
    runs = ev.scored_runs(data.events, data, scorer_for(attacker, benign, when), lookback_seconds=0)
    by_score = ev.replay_runs(runs, data, 0.5, cap=1, order="score")
    assert by_score["attacks_flagged"] == 1
    assert by_score["attacks_displaced_by_the_cap"] == 1  # the benign anomaly outranked it
    assert by_score["attack_windows_lost_to_cap"] == 1
    assert by_score["median_score_of_windows_lost_to_cap"] == pytest.approx(0.6)
    reverse = ev.replay_runs(runs, data, 0.5, cap=1, order="reverse")
    assert reverse["attacks_displaced_by_the_cap"] == 0  # counterfactual: the attack goes first
    assert reverse["benign_windows_lost_to_cap"] == 1


def test_random_ordering_is_reproducible_and_only_a_counterfactual() -> None:
    data, attacker, benign = cap_scene()
    runs = ev.scored_runs(
        data.events, data, scorer_for(attacker, benign, sv.EPOCH + 52 * WINDOW), lookback_seconds=0
    )
    a = ev.replay_runs(runs, data, 0.5, cap=1, order="random", order_seed=5)
    b = ev.replay_runs(runs, data, 0.5, cap=1, order="random", order_seed=5)
    assert a == b
    assert a["order"] == "random"
    default = ev.simulate_production_runs(
        data.events, data, scorer_for(attacker, benign, sv.EPOCH + 52 * WINDOW), 0.5, cap=1
    )
    assert default["order"] == "score"  # the service's own behaviour is the default
