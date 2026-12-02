"""The benign-traffic baseline harness: determinism, labelling and structure (SYNTHETIC)."""

import pytest

from app.modules.detection import benchmark
from app.modules.detection.rules import ALL_RULES

SEED, DAYS = 7, 9  # short run keeps the unit test fast


def test_report_is_deterministic_for_a_seed() -> None:
    a = benchmark.render(benchmark.run_baseline(SEED, DAYS))
    b = benchmark.render(benchmark.run_baseline(SEED, DAYS))
    assert a == b


def test_different_seeds_give_different_corpora() -> None:
    one = benchmark.generate_benign(1, DAYS).events
    two = benchmark.generate_benign(2, DAYS).events
    assert [e.timestamp for e in one[:50]] != [e.timestamp for e in two[:50]]


def test_report_structure_and_synthetic_labelling() -> None:
    report = benchmark.run_baseline(SEED, DAYS)
    assert report["data_kind"] == "synthetic_benign"
    assert "SYNTHETIC" in report["notice"]
    assert "not a real-world" in report["notice"]
    assert set(report["rules"]) == {r.key for r in ALL_RULES}
    assert report["total_false_positive_alerts"] == sum(
        r["alerts"] for r in report["rules"].values()
    )
    assert report["corpus"]["events"] > 0


def test_corpus_covers_every_profile_and_stays_in_range() -> None:
    corpus = benchmark.generate_benign(SEED, DAYS)
    seen = set(corpus.ip_profile.values())
    assert {p.name for p in benchmark.PROFILES} | set(benchmark.ROAMING_KINDS) <= seen
    end = benchmark.EPOCH.replace(day=benchmark.EPOCH.day + DAYS)
    assert all(benchmark.EPOCH <= e.timestamp < end for e in corpus.events)
    ids = [e.id for e in corpus.events]
    assert len(ids) == len(set(ids))


def test_run_requires_more_days_than_warmup() -> None:
    with pytest.raises(ValueError, match="warm-up"):
        benchmark.run_baseline(SEED, benchmark.WARMUP_DAYS)


def test_standard_corpus_does_not_trigger_the_long_horizon_rules() -> None:
    report = benchmark.run_baseline(SEED, DAYS)
    assert report["alerts_from_long_horizon_rules"] == 0
    assert report["alerts_from_rules_enabled_by_default"] == report["total_false_positive_alerts"]
    for key in ("auth.slow_brute_force", "auth.password_spray", "auth.distributed_brute_force"):
        assert report["rules"][key]["enabled_by_default"] is False


def test_extended_corpus_adds_hard_cases_without_changing_the_standard_part() -> None:
    standard = benchmark.generate_benign(SEED, DAYS)
    extended = benchmark.generate_benign(SEED, DAYS, extended=True)
    std_ids = {(e.timestamp, e.source_ip, e.username) for e in standard.events}
    ext_ids = {(e.timestamp, e.source_ip, e.username) for e in extended.events}
    assert std_ids <= ext_ids  # appended last: every original event is still there
    assert {"campus_nat", "batch_client", "misconfigured_probe"} <= set(
        extended.ip_profile.values()
    )


def test_extended_baseline_reports_probe_as_a_benign_slow_alert() -> None:
    report = benchmark.run_baseline(SEED, DAYS, extended=True)
    slow = report["rules"]["auth.slow_brute_force"]
    assert slow["by_profile"] == {"misconfigured_probe": slow["alerts"]}
    assert slow["alerts"] >= 1
    assert report["rules"]["auth.password_spray"]["alerts"] == 0
    assert report["rules"]["auth.distributed_brute_force"]["alerts"] == 0
