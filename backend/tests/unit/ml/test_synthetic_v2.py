"""Stage 1 of ML evaluation v2: the SYNTHETIC generator and scenario catalogue.

Covers determinism (across processes and hash seeds), independence of random streams, leakage
control, label integrity, scenario shapes and parameter bounds, compatibility with the unchanged
feature extraction, v1 reproducibility, and isolation. No metrics are computed here.
"""

import ast
import hashlib
import json
import os
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import pytest

from app.modules.events.schemas import Category, Outcome, Severity
from app.modules.ml import synthetic as v1
from app.modules.ml import synthetic_v2 as sv
from app.modules.ml.features import build_windows

WINDOW = timedelta(seconds=900)
SMALL: dict[str, Any] = {
    "seed": 3, "role": "eval", "start": sv.EPOCH, "windows": 48, "window": WINDOW,
    "benign_entities": 15, "ip_prefix": "10.2.0",
}  # fmt: skip


def gen(plan: tuple[sv.AttackPlan, ...] = (), **kw: Any) -> sv.SyntheticSetV2:
    return sv.generate_v2(**{**SMALL, **kw}, plan=plan)


def digest(events: list[Any]) -> str:
    h = hashlib.sha256()
    for e in events:
        h.update(f"{e.id}|{e.timestamp.isoformat()}|{e.source_ip}|{e.outcome.value}|".encode())
        h.update(f"{e.username}|{e.destination_ip}|{e.severity.value}".encode())
    return h.hexdigest()


def component(event: Any) -> str:
    return str(event.id).rsplit("/", 1)[0]


def window_of(data: sv.SyntheticSetV2, event: Any) -> datetime:
    return data.start + int((event.timestamp - data.start) / data.window) * data.window


def by_attack(data: sv.SyntheticSetV2) -> dict[str, list[Any]]:
    out: dict[str, list[Any]] = defaultdict(list)
    for e in data.events:
        if component(e).startswith("a:"):
            out[component(e)[2:]].append(e)
    return out


FULL = sv.plan_for(2)


@pytest.fixture(scope="module")
def full() -> sv.SyntheticSetV2:
    return gen(FULL, hard_benign_per_category=2)


# --- v1 stays reproducible ---


def test_v1_generator_output_is_unchanged() -> None:
    data = v1.generate(
        seed=20261201, start=datetime(2026, 1, 5, tzinfo=UTC), windows=24, window=WINDOW,
        benign_entities=6, ip_prefix="10.1.0", attack_scenarios=v1.SCENARIOS,
        attacks_per_scenario=2, compromised_windows=3,
    )  # fmt: skip
    h = hashlib.sha256()
    for e in data.events:
        h.update(
            f"{e.id}|{e.timestamp.isoformat()}|{e.source_ip}|{e.outcome.value}|"
            f"{e.username}|{e.destination_ip}".encode()
        )
    assert len(data.events) == 3228
    assert h.hexdigest() == "384fc0fd23916a8293202ddeb97d4c89297cdbf3b579916d84cd7ffedfdc52b9"


# --- determinism and independence ---


def test_same_inputs_give_identical_events_and_labels() -> None:
    a, b = gen(FULL, hard_benign_per_category=1), gen(FULL, hard_benign_per_category=1)
    assert digest(a.events) == digest(b.events)
    assert a.labels == b.labels
    assert a.attacks == b.attacks


def test_seeds_and_roles_give_different_data() -> None:
    base = digest(gen(FULL).events)
    assert digest(gen(FULL, seed=4).events) != base
    assert digest(gen(FULL, role="train").events) != base


def test_results_are_identical_across_processes_and_hash_seeds() -> None:
    code = (
        "import hashlib,datetime as d;from app.modules.ml import synthetic_v2 as s;"
        "x=s.generate_v2(seed=3,role='eval',start=s.EPOCH,windows=24,"
        "window=d.timedelta(seconds=900),benign_entities=6,ip_prefix='10.2.0',"
        "plan=s.plan_for(1),hard_benign_per_category=1);"
        "h=hashlib.sha256();"
        "[h.update(f'{e.id}{e.timestamp}{e.source_ip}{e.username}'.encode()) for e in x.events];"
        "print(h.hexdigest())"
    )
    outputs = []
    for hash_seed in ("1", "2"):
        env = {**os.environ, "PYTHONHASHSEED": hash_seed}
        done = subprocess.run(  # noqa: S603 - fixed argv, no shell, no user input
            [sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True
        )
        outputs.append(done.stdout.strip().splitlines()[-1])
    assert outputs[0] == outputs[1]


def test_adding_a_scenario_never_changes_another_components_events() -> None:
    a = sv.AttackPlan("brute_force", "1x", 3)
    b = sv.AttackPlan("distributed", "10", 2)
    only_a, both = gen((a,)), gen((a, b))
    assert digest([e for e in only_a.events if component(e).startswith(("b:", "a:brute"))]) == (
        digest([e for e in both.events if component(e).startswith(("b:", "a:brute"))])
    )
    # ... nor does the order of the plan matter.
    assert digest(gen((a, b)).events) == digest(gen((b, a)).events)


def test_overlapping_attacks_get_the_same_labels_whatever_the_plan_order() -> None:
    plans = (
        sv.AttackPlan("compromised_host", "20%", 40),
        sv.AttackPlan("shared_account_low_rate", "3"),
    )
    forward, backward = gen(plans), gen(tuple(reversed(plans)))
    assert int(forward.meta["label_overlaps"]) > 0  # otherwise this test proves nothing
    assert forward.labels == backward.labels
    assert forward.meta["label_overlaps"] == backward.meta["label_overlaps"]


# --- leakage control ---


def test_split_is_entity_disjoint_ordered_and_attack_free_in_training() -> None:
    split = sv.make_split(5, sv.SplitSetup(hard_benign_per_category=1))
    assert not split.train.entities & split.evaluation.entities
    assert split.train.events[-1].timestamp < split.evaluation.events[0].timestamp
    assert split.train.attacks == {}
    assert split.evaluation.attacks
    assert not split.evaluation.attacker_entities & split.evaluation.benign_entities


def test_leakage_guard_rejects_each_violation() -> None:
    train, evaluation = gen(role="train", ip_prefix="10.1.0"), gen(sv.plan_for(1))
    later = sv.generate_v2(**{**SMALL, "start": sv.EPOCH + 48 * WINDOW, "ip_prefix": "10.9.0"})
    with pytest.raises(AssertionError, match="overlaps the training"):
        sv.assert_no_leakage(later, train)
    with pytest.raises(AssertionError, match="entities overlap"):
        sv.assert_no_leakage(train, gen(ip_prefix="10.1.0", start=sv.EPOCH + 48 * WINDOW))
    with pytest.raises(AssertionError, match="must not contain attacks"):
        sv.assert_no_leakage(evaluation, later)


# --- catalogue and parameter bounds ---


def test_catalogue_covers_the_required_breadth() -> None:
    assert len(sv.FAMILIES) >= 8
    assert all(len(f.levels) >= 3 for f in sv.FAMILIES)
    assert all(len(set(f.levels)) == len(f.levels) for f in sv.FAMILIES)
    assert sum(f.gap for f in sv.FAMILIES) >= 3
    assert {f.name for f in sv.FAMILIES if f.gap} >= {
        "nat_dilution", "distributed", "shared_account_low_rate",
    }  # fmt: skip
    json.dumps(sv.catalogue())  # serialisable for reports
    assert all(c["note"] for c in sv.catalogue() if c["structural_gap"])


@pytest.mark.parametrize(
    ("family", "level", "count"),
    [
        ("nope", "1x", 1),
        ("brute_force", "9x", 1),
        ("brute_force", "1x", 0),
        ("brute_force", "1x", 65),
    ],
)
def test_invalid_plans_are_rejected(family: str, level: str, count: int) -> None:
    with pytest.raises(ValueError, match=r"family|level|count"):
        sv.AttackPlan(family, level, count)


@pytest.mark.parametrize(
    "bad",
    [
        {"start": sv.EPOCH + timedelta(seconds=1)},
        {"windows": 1},
        {"benign_entities": 0},
        {"benign_entities": sv.MAX_BENIGN_HOSTS + 1},
        {"hard_benign_per_category": sv.MAX_HARD_PER_CATEGORY + 1},
        {"severity_mode": "loud"},
    ],
)
def test_invalid_generator_arguments_are_rejected(bad: dict[str, Any]) -> None:
    with pytest.raises(
        ValueError, match=r"aligned|windows|benign_entities|hard_benign|severity_mode"
    ):
        gen(**bad)


# --- generic integrity ---


def test_events_are_well_formed(full: sv.SyntheticSetV2) -> None:
    ids = [e.id for e in full.events]
    assert len(ids) == len(set(ids))
    assert [(e.timestamp, e.id) for e in full.events] == sorted(
        (e.timestamp, e.id) for e in full.events
    )
    end = full.start + full.windows * full.window
    for e in full.events:
        assert full.start <= e.timestamp < end
        ip_address(e.source_ip)
        assert e.is_failed_auth == (
            e.category is Category.AUTHENTICATION and e.outcome is Outcome.FAILURE
        )
        assert not (e.is_failed_auth and e.is_successful_auth)
        assert e.is_denied == (e.http_status == 403)
        assert (e.username is not None) == (e.category is Category.AUTHENTICATION)


def test_labels_are_consistent_with_the_events(full: sv.SyntheticSetV2) -> None:
    present = {(f"ip:{e.source_ip}", window_of(full, e)) for e in full.events}
    for (entity, w_start), label in full.labels.items():
        assert (entity, w_start) in present or label.category == sv.BENIGN
        if label.is_attack:
            assert label.attack_id in full.attacks
            owners = {
                component(e)
                for e in full.events
                if f"ip:{e.source_ip}" == entity and window_of(full, e) == w_start
            }
            assert f"a:{label.attack_id}" in owners  # the label owner really has events there
        else:
            assert label.category in sv.HARD_CATEGORIES
            assert entity.removeprefix("ip:") in {
                e.source_ip for e in full.events if component(e).startswith("h:")
            }
    attack_windows = {k for k, lab in full.labels.items() if lab.is_attack}
    for e in full.events:
        if component(e).startswith(("a:", "n:")):
            assert (f"ip:{e.source_ip}", window_of(full, e)) in attack_windows


def test_every_attack_window_in_every_record_is_an_attack_window(full: sv.SyntheticSetV2) -> None:
    for record in full.attacks.values():
        for key in record.windows:
            assert full.labels[key].is_attack
        assert set(record.entities) == {e for e, _ in record.windows}


def test_benign_companion_traffic_exists_only_for_nat_dilution(full: sv.SyntheticSetV2) -> None:
    companions = {component(e)[2:] for e in full.events if component(e).startswith("n:")}
    assert companions
    assert all(full.attacks[c].family == "nat_dilution" for c in companions)


def test_generated_events_work_with_the_unchanged_feature_extraction(
    full: sv.SyntheticSetV2,
) -> None:
    now = full.start + (full.windows + 1) * full.window
    built = build_windows(full.events, window=full.window, now=now, min_events=5, max_windows=10**6)
    assert len(built.windows) > 100
    assert all(all(v == v and abs(v) < 1e3 for v in w.vector) for w in built.windows)


# --- scenario shapes ---


def counts(plan: sv.AttackPlan, **kw: Any) -> list[int]:
    data = gen((plan,), **kw)
    return sorted(len(v) for v in by_attack(data).values())


def test_intensity_levels_scale_the_event_count() -> None:
    medians = [
        statistics.median(counts(sv.AttackPlan("brute_force", lv, 12)))
        for lv in ("0.25x", "0.5x", "1x", "2x", "4x")
    ]
    assert medians == sorted(medians)
    assert medians[-1] > 8 * medians[0] * 0.6
    assert 80 <= medians[2] <= 200  # 1x is the v1 range


def test_subtle_blend_moves_the_attack_towards_benign() -> None:
    def failure_share(level: str) -> float:
        events = [
            e
            for es in by_attack(gen((sv.AttackPlan("subtle_blend", level, 10),))).values()
            for e in es
        ]
        return float(sum(e.is_failed_auth for e in events) / len(events))

    shares = [failure_share(lv) for lv in ("0.0", "0.25", "0.5", "0.75")]
    assert shares == sorted(shares, reverse=True)
    assert shares[0] > 0.9
    assert shares[-1] < 0.5


@pytest.mark.parametrize("level", ["1:1", "1:10", "1:50"])
def test_nat_dilution_has_the_stated_legitimate_ratio(level: str) -> None:
    data = gen((sv.AttackPlan("nat_dilution", level, 3),))
    attack, legit = (
        by_attack(data),
        Counter(component(e)[2:] for e in data.events if component(e).startswith("n:")),
    )
    for aid, events in attack.items():
        assert legit[aid] == len(events) * int(level.split(":")[1])


@pytest.mark.parametrize("level", ["10", "30", "100"])
def test_distributed_attack_is_many_tiny_windows_on_one_account(level: str) -> None:
    data = gen((sv.AttackPlan("distributed", level, 2),), windows=96)
    for aid, events in by_attack(data).items():
        record = data.attacks[aid]
        assert len(record.entities) == int(level)
        assert {e.username for e in events} == {record.victim_user}
        per_window = Counter((e.source_ip, window_of(data, e)) for e in events)
        assert max(per_window.values()) <= 3  # below the model's minimum of 5 events
        assert all(e.is_failed_auth for e in events)
    assert all(data.labels[key].is_attack for r in data.attacks.values() for key in r.windows)


@pytest.mark.parametrize("level", ["2", "5", "10", "20"])
def test_slow_attack_spans_every_window_of_a_day(level: str) -> None:
    data = gen((sv.AttackPlan("low_and_slow_multiwindow", level, 2),), windows=96)
    for aid, events in by_attack(data).items():
        assert len(data.attacks[aid].windows) == 96
        per_window = Counter(window_of(data, e) for e in events)
        assert len(per_window) == 96
        assert statistics.mean(per_window.values()) == pytest.approx(int(level), rel=0.25)


def test_compromised_host_share_is_as_stated() -> None:
    for level, share in (("5%", 0.05), ("20%", 0.2), ("50%", 0.5)):
        data = gen((sv.AttackPlan("compromised_host", level, 12),))
        for aid, events in by_attack(data).items():
            ((entity, w_start),) = data.attacks[aid].windows
            benign = sum(
                1 for e in data.events
                if component(e).startswith("b:") and f"ip:{e.source_ip}" == entity
                and window_of(data, e) == w_start
            )  # fmt: skip
            # events = round(benign * share / (1 - share)), at least 1: on a quiet window the
            # realised share of a small level is therefore higher than stated (never lower).
            assert len(events) == max(1, round(benign * share / (1 - share)))
    full_data = gen((sv.AttackPlan("compromised_host", "100%", 6),))
    for aid in full_data.attacks:
        ((entity, w_start),) = full_data.attacks[aid].windows
        assert not [
            e for e in full_data.events
            if component(e).startswith("b:") and f"ip:{e.source_ip}" == entity
            and window_of(full_data, e) == w_start
        ]  # fmt: skip


@pytest.mark.parametrize("level", ["1", "3", "6"])
def test_shared_account_attack_hides_on_twelve_ordinary_hosts(level: str) -> None:
    data = gen((sv.AttackPlan("shared_account_low_rate", level, 1),))
    (record,) = data.attacks.values()
    assert len(record.entities) == 12
    assert set(record.entities) <= data.benign_entities  # the hosts are ordinary hosts
    assert not data.attacker_entities
    events = next(iter(by_attack(data).values()))
    assert {e.username for e in events} == {"svc-shared"}
    per = Counter((e.source_ip, window_of(data, e)) for e in events)
    assert set(per.values()) == {int(level)}


def test_mixed_campaign_is_a_spray_window_then_a_guessing_window() -> None:
    data = gen((sv.AttackPlan("mixed_campaign", "1x", 4),))
    for record in data.attacks.values():
        (a, w1), (b, w2) = record.windows
        assert a == b
        assert w2 - w1 == data.window


# --- severity mode ---


def test_attack_severity_is_benign_like_by_default_and_v1_on_request() -> None:
    plan = (sv.AttackPlan("brute_force", "1x", 3), sv.AttackPlan("denied_scan", "1x", 3))
    quiet = [e for es in by_attack(gen(plan)).values() for e in es]
    assert {e.severity for e in quiet} == {Severity.INFO}
    loud = by_attack(gen(plan, severity_mode="as_v1"))
    sev = {aid.split(":")[0]: {e.severity for e in es} for aid, es in loud.items()}
    assert sev["brute_force"] == {Severity.HIGH}  # v1 labels these attack events High
    assert sev["denied_scan"] == {Severity.MEDIUM}


# --- hard benign ---


def test_hard_benign_categories_are_all_present_and_never_attacks(full: sv.SyntheticSetV2) -> None:
    categories = Counter(lab.category for lab in full.labels.values() if not lab.is_attack)
    assert set(categories) == set(sv.HARD_CATEGORIES)
    assert all(
        not lab.is_attack
        for (ent, _), lab in full.labels.items()
        if lab.category in sv.HARD_CATEGORIES
    )
    hard_hosts = {e.source_ip for e in full.events if component(e).startswith("h:")}
    assert len(hard_hosts) == 2 * len(sv.HARD_CATEGORIES)
    assert not {f"ip:{ip}" for ip in hard_hosts} & full.attacker_entities


def test_episodes_look_like_what_they_are_called(full: sv.SyntheticSetV2) -> None:
    sizes: dict[str, list[int]] = defaultdict(list)
    per = Counter((e.source_ip, window_of(full, e)) for e in full.events)
    for (entity, w_start), lab in full.labels.items():
        if lab.category in ("retry_storm", "vuln_scan", "chatty_collector"):
            sizes[lab.category].append(per[(entity.removeprefix("ip:"), w_start)])
    assert min(sizes["retry_storm"]) >= 40
    assert min(sizes["vuln_scan"]) >= 100
    assert min(sizes["chatty_collector"]) >= 300


def test_the_typical_benign_mix_alone_has_no_hard_labels() -> None:
    assert gen().labels == {}


# --- isolation ---


def test_the_generator_imports_nothing_beyond_pure_event_types_and_v1_data() -> None:
    path = Path(sv.__file__)
    found = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
        elif isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
    internal = {m for m in found if m.startswith("app.")}
    assert internal == {
        "app.modules.detection.normalization",
        "app.modules.events.schemas",
        "app.modules.ml.synthetic",
    }
    assert not found & {
        "socket",
        "http",
        "urllib",
        "requests",
        "httpx",
        "pymongo",
        "subprocess",
        "os",
    }


# --- Stage 3-5 extensions: shift, incident, forced attack window ---


def digest_with_labels(data: sv.SyntheticSetV2) -> str:
    h = hashlib.sha256()
    for e in data.events:
        h.update(
            f"{e.id}|{e.timestamp.isoformat()}|{e.source_ip}|{e.outcome.value}|"
            f"{e.username}|{e.destination_ip}|{e.severity.value}".encode()
        )
    for key in sorted(data.labels):
        h.update(f"{key}{data.labels[key]}".encode())
    return h.hexdigest()


def test_default_output_is_pinned_so_earlier_results_stay_valid() -> None:
    evaluation = gen(
        sv.plan_for(2), seed=3, windows=48, benign_entities=15, hard_benign_per_category=1
    )
    training = sv.generate_v2(**{**SMALL, "role": "train", "windows": 48, "benign_entities": 10,
                                 "ip_prefix": "10.1.0"})  # fmt: skip
    assert digest_with_labels(evaluation) == (
        "4f2ef27d156c5387283c935cddf268395dd5af608669fe236ac6903198a8cb2c"
    )
    assert digest_with_labels(training) == (
        "72c7a920019d46a0e5e498839f086803366a89300d6547bb9d7ff8493f20d6fa"
    )


def test_the_neutral_shift_changes_nothing() -> None:
    assert digest_with_labels(gen(shift=sv.Shift())) == digest_with_labels(gen())


def counts_by_host(data: sv.SyntheticSetV2) -> dict[str, int]:
    return dict(Counter(e.source_ip for e in data.events))


def test_volume_and_failure_shifts_scale_what_they_say() -> None:
    base = gen()
    doubled = gen(shift=sv.Shift(volume_scale=2.0))
    assert sum(counts_by_host(doubled).values()) == pytest.approx(
        2 * sum(counts_by_host(base).values()), rel=0.1
    )
    failing = gen(shift=sv.Shift(fail_scale=4.0))

    def share(d: sv.SyntheticSetV2) -> float:
        return sum(e.is_failed_auth for e in d.events) / len(d.events)

    assert share(failing) == pytest.approx(4 * share(base), rel=0.25)


def test_a_shifted_daily_rhythm_moves_the_busiest_hour() -> None:
    def busiest_hour(data: sv.SyntheticSetV2) -> int:
        hours = Counter(e.timestamp.hour for e in data.events)
        return hours.most_common(1)[0][0]

    base = gen(windows=96)
    moved = gen(windows=96, shift=sv.Shift(peak_hour=1))
    assert abs(busiest_hour(base) - 13) <= 2
    assert busiest_hour(moved) in (23, 0, 1, 2, 3)


def test_daily_growth_compounds_over_elapsed_days() -> None:
    data = gen(windows=96 * 4, shift=sv.Shift(daily_growth=0.2))
    flat = gen(windows=96 * 4)
    per_day = [
        sum(1 for e in data.events if (e.timestamp - data.start).days == d) for d in range(4)
    ]
    flat_day = [
        sum(1 for e in flat.events if (e.timestamp - flat.start).days == d) for d in range(4)
    ]
    ratios = [a / b for a, b in zip(per_day, flat_day, strict=True)]
    for day, ratio in enumerate(ratios):  # growth compounds continuously: day d averages d + 0.5
        assert ratio == pytest.approx(1.2 ** (day + 0.5), rel=0.12)


def test_new_population_replaces_the_stated_share_of_hosts() -> None:
    base = gen(benign_entities=20)
    shifted = gen(benign_entities=20, shift=sv.Shift(new_population_fraction=0.5))
    changed = [
        ip for ip, n in counts_by_host(shifted).items() if abs(n - counts_by_host(base)[ip]) > 50
    ]
    assert 7 <= len(changed) <= 10  # about half of the 20 hosts behave differently


@pytest.mark.parametrize(
    "bad",
    [
        {"volume_scale": 0.0}, {"fail_scale": -1.0}, {"peak_hour": 24}, {"daily_growth": 1.5},
        {"new_population_fraction": 1.1},
    ],
)  # fmt: skip
def test_invalid_shifts_are_rejected(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"must be"):
        sv.Shift(**bad)


@pytest.mark.parametrize(("kind", "label"), [("credential_outage", "fleet_credential_outage"),
                                             ("deployment", "fleet_deployment")])  # fmt: skip
def test_an_incident_hits_the_stated_share_of_hosts_and_is_labelled_benign(
    kind: Any, label: str
) -> None:
    data = gen(benign_entities=20, incident=sv.Incident(kind, 0.25, window=10, length=2))
    hit = {k for k, lab in data.labels.items() if lab.category == label}
    assert not any(lab.is_attack for lab in data.labels.values())
    assert len({e for e, _ in hit}) == 5
    assert {w for _, w in hit} == {sv.EPOCH + 10 * WINDOW, sv.EPOCH + 11 * WINDOW}
    storm = [e for e in data.events if component(e).startswith("i:")]
    assert storm
    if kind == "credential_outage":
        assert sum(e.is_failed_auth for e in storm) / len(storm) > 0.8


def test_an_incident_does_not_disturb_the_other_components() -> None:
    plain, hit = gen(), gen(incident=sv.Incident("credential_outage", 0.5, window=5))

    def keep(d: sv.SyntheticSetV2) -> str:
        return digest([e for e in d.events if not component(e).startswith("i:")])

    assert keep(plain) == keep(hit)


@pytest.mark.parametrize(
    "bad", [{"fraction": 0.0}, {"fraction": 1.5}, {"window": -1}, {"length": 0}]
)
def test_invalid_incidents_are_rejected(bad: dict[str, Any]) -> None:
    args: dict[str, Any] = {"kind": "deployment", "fraction": 0.5, "window": 3, **bad}
    with pytest.raises(ValueError, match=r"fraction|window"):
        sv.Incident(**args)
    with pytest.raises(ValueError, match=r"outside"):
        gen(incident=sv.Incident("deployment", 0.5, window=999))


def test_attack_window_forces_every_attack_into_one_window_without_moving_the_rest() -> None:
    plan = sv.plan_for(2, ("brute_force", "password_spray", "nat_dilution", "mixed_campaign"))
    free, forced = gen(plan), gen(plan, attack_window=20)
    for record in forced.attacks.values():
        assert record.windows[0][1] == sv.EPOCH + 20 * WINDOW
    assert digest([e for e in free.events if component(e).startswith("b:")]) == digest(
        [e for e in forced.events if component(e).startswith("b:")]
    )
    with pytest.raises(ValueError, match=r"outside"):
        gen(plan, attack_window=48)
