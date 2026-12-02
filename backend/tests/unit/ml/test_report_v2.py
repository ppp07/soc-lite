"""Stage 5 of ML evaluation v2: the final report is assembled from the results, labelled
SYNTHETIC, consistent between its JSON and Markdown forms, and isolated from production."""

import ast
import json
from pathlib import Path
from typing import Any

import pytest

from app.modules.ml import drift_v2 as dr
from app.modules.ml import evaluation_v2 as ev
from app.modules.ml import report_v2 as rp
from app.modules.ml import stability_v2 as st
from app.modules.ml import synthetic_v2 as sv

TINY = sv.SplitSetup(train_windows=48, train_entities=10, eval_windows=48, eval_entities=6)


@pytest.fixture(scope="module")
def results() -> dict[str, Any]:
    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(st, "MODEL_SEEDS", (1, 2))
        mp.setattr(st, "MODEL_STABILITY_DATA_SEEDS", 1)
        mp.setattr(st, "TRAINING_SIZES", (("shipped", 20, 96),))
        mp.setattr(st, "CONTAMINATION", (("0%", 0), ("10%", 48)))
        mp.setattr(st, "SHIFTS", {"volume": (("x3", sv.Shift(volume_scale=3.0)),)})
        mp.setattr(st, "CAP_HOSTS", 30)
        mp.setattr(
            st,
            "CAP_SCENARIOS",
            (
                ("quiet", 0.0, False, "benign_like"),
                ("outage on all hosts", 1.0, True, "benign_like"),
            ),
        )
        mp.setattr(dr, "REPLICATES", 2)
        mp.setattr(dr, "GRADUAL_DAYS", 2)
        mp.setattr(dr, "GROWTH", (0.2,))
        main = ev.run_evaluation((7,), ("B", "C", "B_as_v1"), per_cell=1, coverage_seeds=1,
                                 include_v1=True, setup=TINY, keep_per_seed=True)  # fmt: skip
        stab = st.run_stability((2001,), (1001,))
        drift = dr.run_drift((3001, 3002), (4001,), (4001,))
    finally:
        mp.undo()
    return rp.build_results(main, stab, drift)


def keys(node: Any) -> list[str]:
    if isinstance(node, dict):
        return [str(k) for k in node] + [x for v in node.values() for x in keys(v)]
    if isinstance(node, list):
        return [x for v in node for x in keys(v)]
    return []


def test_the_results_json_is_synthetic_labelled_and_complete(results: dict[str, Any]) -> None:
    assert results["data_kind"] == "synthetic_v2_final_report"
    assert "SYNTHETIC" in results["notice"]
    assert any("real-world" in c for c in results["claims_not_supported"])
    assert {"v1_vs_v2", "evaluation_v2", "stability", "drift"} <= set(results)
    assert not [k for k in keys(results) if "accuracy" in k.lower()]
    json.dumps(results, sort_keys=True)


def test_per_seed_results_are_preserved(results: dict[str, Any]) -> None:
    for arm in results["evaluation_v2"]["arms"].values():
        assert [r["seed"] for r in arm["per_seed"]] == [7]
        assert set(arm["per_seed"][0]["cells"]) == {f.name for f in sv.FAMILIES}
    assert results["stability"]["model_seed_stability"]["per_fit"]
    assert results["stability"]["data_seed_stability"]["per_seed"]
    assert results["stability"]["alert_cap"]["scenarios"]["quiet"]["score"]["per_seed"]


def test_the_v1_comparison_reproduces_v1_and_labels_what_it_means(results: dict[str, Any]) -> None:
    cmp = results["v1_vs_v2"]
    assert cmp["reproduction_of_v1"]["all_headline_figures_match_the_documented_ones"] is True
    assert cmp["reproduction_of_v1"]["seed_sweep_matches_the_documented_spread"] is True
    assert cmp["v1_headline"]["true_positives"] == 37
    assert set(cmp["like_for_like_scenarios"]) == {
        "brute_force", "password_spray", "denied_scan", "volume_burst", "low_and_slow",
    }  # fmt: skip
    assert "harder, broader test, not a worse model" in cmp["reading_the_comparison"]
    assert cmp["v1_projected_precision_by_prevalence"]


def test_the_markdown_has_every_section_and_no_unformatted_values(results: dict[str, Any]) -> None:
    md = rp.render_markdown(results)
    for heading in (
        "## 1. v1 versus v2",
        "## 2. Per-scenario results",
        "## 3. False positives",
        "## 4. Structural blind spots", "## 5. Stability and sensitivity",
        "## 6. Alert cap at 200 hosts",
        "## 7. Drift signals",
        "## 8. Coverage",
        "## 9. Limitations",
    ):  # fmt: skip
        assert heading in md
    assert "SYNTHETIC" in md
    assert "Not supported by this evaluation" in md
    assert "no combined score" in md
    assert "SIMULATED scalability experiment" in md
    assert "registered but OFF" in md.replace("registered, but OFF", "registered but OFF")
    assert "None" not in md
    assert "nan" not in md.lower().split()
    assert "accuracy" not in md.lower().replace("not a real-world accuracy", "").replace(
        "real-world detection accuracy", ""
    ).replace("accuracy, precision", "")


def test_the_markdown_numbers_come_from_the_json(results: dict[str, Any]) -> None:
    md = rp.render_markdown(results)
    b = results["evaluation_v2"]["arms"]["B"]
    fpr = b["benign_false_positive_rate"]
    assert rp.rng(fpr, digits=2) in md
    first = b["cells"]["brute_force"]["1x"]
    assert rp.pct(first["window_recall_incl_unscored"]) in md


def test_an_unfinished_drift_evaluation_is_marked_pending_and_reports_no_numbers(
    results: dict[str, Any],
) -> None:
    pending = rp.build_results(results["evaluation_v2"], results["stability"], None)
    assert pending["drift"]["status"] == "pending"
    assert pending["drift"]["measured"] is False
    md = rp.render_markdown(pending)
    assert "NOT MEASURED (pending)" in md
    assert "no figure is claimed" in md
    assert "False alarms without drift" not in md
    assert "Gradual drift" not in md
    assert "None" not in md
    json.dumps(pending, sort_keys=True)


def test_rendering_is_deterministic(results: dict[str, Any]) -> None:
    assert rp.render_markdown(results) == rp.render_markdown(results)


def test_the_cli_writes_exactly_the_two_report_files(
    results: dict[str, Any], tmp_path: Path
) -> None:
    files = {}
    for name, key in (("main", "evaluation_v2"), ("stab", "stability"), ("drift", "drift")):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(results[key]))
        files[name] = path
    out = tmp_path / "report"
    code = rp.main(["--main", str(files["main"]), "--stability", str(files["stab"]),
                    "--drift", str(files["drift"]), "--out", str(out)])  # fmt: skip
    assert code == 0
    assert sorted(p.name for p in out.iterdir()) == ["report.md", "results.json"]
    again = json.loads((out / "results.json").read_text())
    assert again["data_kind"] == "synthetic_v2_final_report"
    assert (out / "report.md").read_text() == rp.render_markdown(again)


def test_the_report_module_only_reads_result_files_and_cannot_reach_production() -> None:
    source = Path(rp.__file__).read_text()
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
        "app.modules.ml.synthetic_v2",
        "app.modules.ml.features.FEATURE_NAMES",
    }
    assert not plain & {"pymongo", "socket", "http", "urllib", "httpx", "requests", "subprocess",
                        "numpy", "sklearn"}  # fmt: skip
    for forbidden in ("ModelStore", "train_synthetic", "MlRepository", "get_settings", "ml_model"):
        assert forbidden not in source
