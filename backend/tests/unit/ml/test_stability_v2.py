"""Stage 3 of ML evaluation v2: stability, sensitivity and the 200-host alert-cap experiment.

Small configurations keep these fast; the full 20-seed run is the CLI. All data is SYNTHETIC.
"""

import ast
import json
import re
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from app.modules.ml import stability_v2 as st
from app.modules.ml import synthetic_v2 as sv
from app.modules.ml.features import FEATURE_NAMES

SEEDS = (2001, 2002)


@pytest.fixture(scope="module")
def caches() -> list[st.SeedCache]:
    return [st.build_cache(s) for s in SEEDS]


# --- helpers ---


def test_rank_helpers_have_known_answers() -> None:
    a = np.array([1.0, 2.0, 3.0, 4.0])
    assert st.spearman(a, a * 10) == pytest.approx(1.0)
    assert st.spearman(a, a[::-1].copy()) == pytest.approx(-1.0)
    assert st.spearman(a, np.ones(4)) is None  # undefined, never 0
    x, y = np.array([True, True, False, False]), np.array([True, False, True, False])
    assert st.jaccard(x, y) == pytest.approx(1 / 3)
    assert st.jaccard(np.zeros(3, dtype=bool), np.zeros(3, dtype=bool)) is None


def test_masking_a_feature_never_changes_the_caller_s_matrix() -> None:
    m = np.arange(20, dtype=np.float64).reshape(2, 10)
    before = m.copy()
    masked = st._mask(m, [3])
    assert (masked[:, 3] == 0).all()
    assert (m == before).all()
    assert st._mask(m, None) is m


# --- cache ---


def test_the_cache_covers_every_key_cell_and_counts_unscored_windows(
    caches: list[st.SeedCache],
) -> None:
    cache = caches[0]
    assert set(cache.cells) == {st.cell_name(*c) for c in st.KEY_CELLS}
    assert len(cache.benign) > 1000
    for cell in cache.cells.values():
        assert cell.total_windows >= len(cell.vectors) > 0


def test_a_model_is_evaluated_without_any_registry_or_activation(
    caches: list[st.SeedCache],
) -> None:
    fitted = st.fit_matrix(caches[0].train)
    metrics, scores = st.evaluate_model(fitted, caches[0])
    assert 0 < metrics["false_positive_rate"] < 0.05
    assert metrics["recall_by_cell"]["brute_force:1x"] == 1.0
    assert len(scores) == len(caches[0].benign) + sum(
        len(c.vectors) for c in caches[0].cells.values()
    )


# --- experiments ---


def test_model_seed_stability_reports_rank_agreement_and_flag_overlap(
    caches: list[st.SeedCache], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(st, "MODEL_SEEDS", (1, 2, 3))
    monkeypatch.setattr(st, "MODEL_STABILITY_DATA_SEEDS", 1)
    out = st.model_seed_stability(caches)
    assert out["fits"] == 3
    rho = out["score_rank_correlation_with_shipped_seed"]
    assert rho["min"] > 0.8  # different forests still rank windows alike
    jac = out["flagged_set_jaccard_with_shipped_seed"]
    assert 0 <= jac["min"] <= jac["max"] <= 1
    assert out["summary"]["threshold"]["n_seeds"] == 3


def test_data_seed_stability_has_one_row_per_world(caches: list[st.SeedCache]) -> None:
    out = st.data_seed_stability(caches)
    assert [r["seed"] for r in out["per_seed"]] == list(SEEDS)
    assert out["summary"]["false_positive_rate"]["n_seeds"] == 2


def test_training_size_reports_the_window_counts_it_trained_on(
    caches: list[st.SeedCache], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(st, "TRAINING_SIZES", (("small", 5, 96), ("shipped", 20, 96)))
    out = st.training_size(caches)["configurations"]
    assert out["small"]["training_windows"]["mean"] < out["shipped"]["training_windows"]["mean"]
    assert out["shipped"]["training_windows"]["mean"] > 1500


def test_contamination_is_real_and_moves_the_threshold_up(
    caches: list[st.SeedCache], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(st, "CONTAMINATION", (("0%", 0), ("10%", 48)))
    out = st.contamination(caches)["configurations"]
    assert out["0%"]["actual_attack_share"]["max"] == 0.0
    assert (
        out["10%"]["actual_attack_share"]["mean"] > 0.05
    )  # attacks really are in the training set
    assert out["10%"]["threshold"]["mean"] > out["0%"]["threshold"]["mean"]


def test_shifts_move_a_frozen_model_s_false_positives_in_the_measured_directions(
    caches: list[st.SeedCache], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        st,
        "SHIFTS",
        {
            "volume": (("x0.5", sv.Shift(volume_scale=0.5)), ("x3", sv.Shift(volume_scale=3.0))),
            "failure_rate": (("x3", sv.Shift(fail_scale=3.0)),),
        },
    )
    report = st.baseline_shift(caches[:1])
    out = report["shifts"]
    fpr = {
        (kind, label): v["false_positive_rate"]["mean"]
        for kind, items in out.items()
        for label, v in items.items()
    }
    base = fpr[("none", "unshifted")]
    assert fpr[("failure_rate", "x3")] > 3 * base  # more failures than trained on: many flags
    assert fpr[("volume", "x0.5")] > 1.5 * base  # smaller windows are noisier
    # Measured, not assumed: three times the volume gives FEWER flags (less noisy ratios), so a
    # volume rise alone is not something this model reacts to.
    assert fpr[("volume", "x3")] < base
    assert "never retrained" in report["note"]


def test_feature_ablation_shows_the_constant_feature_is_inert(caches: list[st.SeedCache]) -> None:
    out = st.feature_ablation(caches)
    inert = out["without_feature"]["high_severity_ratio"]
    assert inert["constant_in_training_for_seeds"] == len(caches)
    assert "high_severity_ratio" not in out["effective_features"]
    assert set(out["effective_features"]) == set(FEATURE_NAMES) - {"high_severity_ratio"}
    assert abs(inert["fpr_change_vs_full"]["mean"]) < 0.005  # nothing real changed
    assert set(out["without_feature"]) == set(FEATURE_NAMES)


# --- the 200-host alert-cap experiment, scaled down ---


def test_the_cap_binds_when_enough_hosts_misbehave_together(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(st, "CAP_HOSTS", 40)
    monkeypatch.setattr(
        st,
        "CAP_SCENARIOS",
        (
            ("quiet", 0.0, False, "benign_like"),
            ("all hosts retry at once", 1.0, True, "benign_like"),
        ),
    )
    out = st.alert_cap((1001,))
    assert out["label"].startswith("SIMULATED scalability experiment")
    quiet = out["scenarios"]["quiet"]["score"]
    storm = out["scenarios"]["all hosts retry at once"]
    assert quiet["runs_where_the_cap_bound"]["max"] == 0
    assert storm["score"]["runs_where_the_cap_bound"]["max"] >= 1  # 40 hosts > a cap of 25
    assert storm["score"]["max_new_candidates_in_one_run"]["max"] > out["cap"]
    assert set(storm) == {"score", "random", "reverse"}
    # Counterfactual orderings cannot make the service's own ordering look better by definition:
    # the service's median attack-alert delay is no worse than the worst-case ordering's.
    d_score = storm["score"]["attack_alert_delay_runs_max"]["max"]
    d_reverse = storm["reverse"]["attack_alert_delay_runs_max"]["max"]
    if d_score is not None and d_reverse is not None:
        assert d_score <= d_reverse
    assert storm["score"]["attacks_displaced_total"] <= storm["score"]["attacks_flagged_total"]


# --- report and isolation ---


def test_the_whole_report_is_synthetic_labelled_and_reproducible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(st, "MODEL_SEEDS", (1, 2))
    monkeypatch.setattr(st, "MODEL_STABILITY_DATA_SEEDS", 1)
    monkeypatch.setattr(st, "TRAINING_SIZES", (("shipped", 20, 96),))
    monkeypatch.setattr(st, "CONTAMINATION", (("0%", 0),))
    monkeypatch.setattr(st, "SHIFTS", {"volume": (("x3", sv.Shift(volume_scale=3.0)),)})
    a = st.run_stability((2001,), ())
    b = st.run_stability((2001,), ())
    assert st.render(a) == st.render(b)
    assert a["data_kind"] == "synthetic_v2_stability"
    assert "SYNTHETIC" in a["notice"]
    assert a["alert_cap"] is None

    def keys(node: Any) -> list[str]:
        if isinstance(node, dict):
            return [str(k) for k in node] + [x for v in node.values() for x in keys(v)]
        if isinstance(node, list):
            return [x for v in node for x in keys(v)]
        return []

    assert not [k for k in keys(a) if "accuracy" in k.lower()]
    json.loads(st.render(a))


def test_the_experiments_only_fit_in_memory_and_cannot_reach_production_state() -> None:
    source = Path(st.__file__).read_text()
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
        "app.modules.ml.synthetic_v2",
        "app.modules.ml.features.FEATURE_NAMES",
        "app.modules.ml.features.WindowFeatures",
        "app.modules.ml.features.build_windows",
        "app.modules.ml.features.to_matrix",
    }
    assert not plain & {"pymongo", "socket", "http", "urllib", "httpx", "requests", "subprocess"}
    for forbidden in (
        "ModelStore",
        "train_synthetic",
        "train_from_stored",
        "MlRepository",
        "get_settings",
    ):
        assert forbidden not in source
    assert set(re.findall(r"ml_model\.(\w+)", source)) == {"FittedModel", "train", "score"}
