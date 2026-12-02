"""Labelled SYNTHETIC low-and-slow attack scenarios replayed against the rules.

Attackers are injected into the seeded benign corpus (benchmark.py) during the evaluated week and
the rules are replayed on a schedule. For each scenario and seed we record whether the new
long-horizon rules, and separately the original rules, raised an alert on the attacker.

This measures how well the rules separate attacks *the project authors wrote* from traffic *the
project authors wrote*. It is not accuracy evidence: real attackers, real traffic and real
accounts differ. Some scenarios are deliberately designed to be missed (known limits); they are
reported as misses, not hidden and not tuned away. Thresholds are never adjusted to this data.

    python -m app.modules.detection.attack_eval [--seeds N] [--days N]
"""

import argparse
import json
import math
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from app.modules.detection import benchmark as bm
from app.modules.detection.benchmark import EPOCH, WARMUP_DAYS, _Corpus
from app.modules.detection.normalization import IpScope
from app.modules.detection.rules import ALL_RULES
from app.modules.events.schemas import Severity

DATA_KIND = "synthetic_attacks"
NOTICE = (
    "SYNTHETIC attacks and benign traffic, both written by the project authors. Detection rates "
    "describe these simulated scenarios only; they are not accuracy on any real network. "
    "Scenarios marked expected_miss are known limits and are reported as misses."
)
DEFAULT_SEEDS = (11, 22, 33, 44, 55)
EVAL_DAYS = WARMUP_DAYS + 3
ATTACKERS_PER_SCENARIO = 8
NEW_RULES = ("auth.slow_brute_force", "auth.password_spray", "auth.distributed_brute_force")


@dataclass(frozen=True, slots=True)
class Scenario:
    name: str
    description: str
    expected: tuple[str, ...]  # rule keys that should catch it
    expected_miss: bool  # a known limit: a miss here is the designed behaviour
    build: Callable[[random.Random, _Corpus, int, Any], "Attack"]


@dataclass(frozen=True, slots=True)
class Attack:
    ips: tuple[str, ...]
    users: tuple[str, ...]
    entity_keys: tuple[str, ...]  # what a correct detection is keyed on


def _fail(c: _Corpus, ip: str, when: Any, user: str, rng: random.Random) -> None:
    c.add(
        ip,
        when,
        fail=True,
        deny=False,
        user=user,
        dest=bm._dest(rng, 2),
        app="idp",
        severity=Severity.INFO,
        scope=IpScope.GLOBAL,
    )


def _ok(c: _Corpus, ip: str, when: Any, user: str, rng: random.Random) -> None:
    c.add(
        ip,
        when,
        fail=False,
        deny=False,
        user=user,
        dest=bm._dest(rng, 2),
        app="idp",
        severity=Severity.INFO,
        scope=IpScope.GLOBAL,
    )


def _ip(n: int) -> str:
    return f"203.0.{113 + n // 250}.{n % 250 + 1}"


def _slow(
    rng: random.Random,
    c: _Corpus,
    n: int,
    t0: Any,
    *,
    count: tuple[int, int],
    hours: tuple[float, float],
    users: int = 2,
    finish_with_success: bool = False,
) -> Attack:
    ip, names = _ip(n), tuple(f"slow-{n}-{i}" for i in range(users))
    k, span = rng.randint(*count), rng.uniform(*hours) * 3600
    for i in range(k):
        _fail(c, ip, t0 + timedelta(seconds=(i + rng.random()) * span / k), rng.choice(names), rng)
    if finish_with_success:
        _ok(c, ip, t0 + timedelta(seconds=span + 60), names[0], rng)
    return Attack((ip,), names, (f"ip:{ip}",))


def _spray(
    rng: random.Random,
    c: _Corpus,
    n: int,
    t0: Any,
    *,
    accounts: tuple[int, int],
    per: tuple[int, int],
    hours: float,
) -> Attack:
    ip, m = _ip(n), rng.randint(*accounts)
    names = tuple(f"spray-{n}-{i}" for i in range(m))
    shots = [name for name in names for _ in range(rng.randint(*per))]
    rng.shuffle(shots)
    for i, name in enumerate(shots):
        _fail(
            c, ip, t0 + timedelta(seconds=(i + rng.random()) * hours * 3600 / len(shots)), name, rng
        )
    return Attack((ip,), names, (f"ip:{ip}",))


def _distributed(
    rng: random.Random,
    c: _Corpus,
    n: int,
    t0: Any,
    *,
    ips: tuple[int, int],
    per: tuple[int, int],
    hours: float,
) -> Attack:
    victim, m = f"victim-{n}", rng.randint(*ips)
    pool = tuple(_ip(1000 + n * 100 + i) for i in range(m))
    shots = [ip for ip in pool for _ in range(rng.randint(*per))]
    rng.shuffle(shots)
    for i, ip in enumerate(shots):
        _fail(
            c,
            ip,
            t0 + timedelta(seconds=(i + rng.random()) * hours * 3600 / len(shots)),
            victim,
            rng,
        )
    return Attack(pool, (victim,), (f"user:{victim}",))


def _spray_behind_gateway(rng: random.Random, c: _Corpus, n: int, t0: Any) -> Attack:
    """A spray from an egress IP that also carries lots of legitimate logins."""
    attack = _spray(rng, c, n, t0, accounts=(15, 30), per=(1, 2), hours=10)
    ip = attack.ips[0]
    for h in range(24):  # ~600 legitimate successful logins a day from the same IP
        for _ in range(25):
            _ok(
                c,
                ip,
                t0 + timedelta(hours=h, seconds=rng.uniform(0, 3600)),
                f"staff-{n}-{rng.randrange(60)}",
                rng,
            )
    return attack


SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        "slow_brute_force",
        "40-100 failures over 12-23h, 1-2 accounts",
        (NEW_RULES[0],),
        False,
        lambda r, c, n, t: _slow(r, c, n, t, count=(40, 100), hours=(12, 23)),
    ),
    Scenario(
        "slow_brute_working_hours",
        "40-80 failures squeezed into 9-10h",
        (NEW_RULES[0],),
        False,
        lambda r, c, n, t: _slow(r, c, n, t, count=(40, 80), hours=(9, 10)),
    ),
    Scenario(
        "slow_brute_then_success",
        "slow guessing that ends with a successful login",
        (NEW_RULES[0],),
        False,
        lambda r, c, n, t: _slow(
            r, c, n, t, count=(40, 80), hours=(12, 20), finish_with_success=True
        ),
    ),
    Scenario(
        "very_slow_one_per_hour",
        "about one failure an hour for 20h (20 failures)",
        (NEW_RULES[0],),
        True,
        lambda r, c, n, t: _slow(r, c, n, t, count=(18, 22), hours=(19, 21)),
    ),
    Scenario(
        "spray",
        "15-80 accounts, 1-2 attempts each, over 8h",
        (NEW_RULES[1],),
        False,
        lambda r, c, n, t: _spray(r, c, n, t, accounts=(15, 80), per=(1, 2), hours=8),
    ),
    Scenario(
        "spray_spread_over_20h",
        "12-30 accounts, one attempt each, over 20h",
        (NEW_RULES[1],),
        False,
        lambda r, c, n, t: _spray(r, c, n, t, accounts=(15, 30), per=(1, 1), hours=20),
    ),
    Scenario(
        "heavy_per_account",
        "12 accounts x 6 attempts over 6h (not a spray; slow rule may fit)",
        (NEW_RULES[1], NEW_RULES[0]),
        False,
        lambda r, c, n, t: _spray(r, c, n, t, accounts=(12, 12), per=(6, 6), hours=6),
    ),
    Scenario(
        "distributed",
        "10-60 IPs, 1-3 failures each against one account, over 12h",
        (NEW_RULES[2],),
        False,
        lambda r, c, n, t: _distributed(r, c, n, t, ips=(10, 60), per=(1, 3), hours=12),
    ),
    Scenario(
        "distributed_small",
        "6 IPs x 5 failures (below the 8-IP threshold)",
        (NEW_RULES[2],),
        True,
        lambda r, c, n, t: _distributed(r, c, n, t, ips=(6, 6), per=(5, 5), hours=12),
    ),
    Scenario(
        "spray_behind_busy_gateway",
        "a spray from an IP with ~600 legitimate logins a day",
        (NEW_RULES[1],),
        True,
        _spray_behind_gateway,
    ),
)


def wilson(successes: int, total: int, z: float = 1.96) -> list[float] | None:
    if total == 0:
        return None
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return [round(max(0.0, centre - half), 3), round(min(1.0, centre + half), 3)]


def _matches(entity_key: str, attack: Attack) -> bool:
    parts = entity_key.split("|")
    return entity_key in attack.entity_keys or any(
        p in {f"ip:{ip}" for ip in attack.ips} | {f"user:{u}" for u in attack.users} for p in parts
    )


def run_seed(seed: int, days: int) -> dict[str, Any]:
    rng = random.Random(seed)  # noqa: S311 - deterministic simulation, not security
    corpus = bm.generate_benign(seed, days)
    labelled: list[tuple[Scenario, Attack]] = []
    shape: dict[int, dict[str, int]] = {}  # id(attack) -> what was injected, for miss analysis
    n = 0
    for scenario in SCENARIOS:
        for _ in range(ATTACKERS_PER_SCENARIO):
            n += 1
            start = EPOCH + timedelta(days=WARMUP_DAYS, hours=rng.uniform(0, 30))
            before = len(corpus.events)
            attack = scenario.build(rng, corpus, n, start)
            injected = [e for e in corpus.events[before:] if e.is_failed_auth]
            shape[id(attack)] = {
                "failures": len(injected),
                "distinct_ips": len({e.source_ip for e in injected}),
                "distinct_accounts": len({e.username for e in injected}),
            }
            labelled.append((scenario, attack))
    corpus.events = [e for e in corpus.events if e.timestamp < EPOCH + timedelta(days=days)]
    corpus.events.sort(key=lambda e: (e.timestamp, e.id))
    detections: dict[str, list[Any]] = {}
    for rule in ALL_RULES:
        alerts, _skipped = bm.replay(rule, corpus.events, days)
        detections[rule.key] = list(alerts.values())
    per_scenario: dict[str, dict[str, int]] = {}
    misses: list[dict[str, Any]] = []
    attacker_entities = [a for _s, a in labelled]
    for scenario, attack in labelled:
        row = per_scenario.setdefault(
            scenario.name,
            {
                "attackers": 0,
                "detected_by_expected_new_rule": 0,
                "detected_by_any_new_rule": 0,
                "detected_by_original_rules": 0,
                "detected_by_nothing": 0,
            },
        )
        hit = {k: any(_matches(d.entity_key, attack) for d in detections[k]) for k in detections}
        new = any(hit[k] for k in NEW_RULES)
        old = any(v for k, v in hit.items() if k not in NEW_RULES)
        row["attackers"] += 1
        row["detected_by_expected_new_rule"] += any(hit[k] for k in scenario.expected)
        row["detected_by_any_new_rule"] += new
        row["detected_by_original_rules"] += old
        row["detected_by_nothing"] += not (new or old)
        if not any(hit[k] for k in scenario.expected):
            misses.append({"scenario": scenario.name, **shape[id(attack)]})
    benign_alerts = [
        {
            "rule": k,
            "entity": d.entity_key,
            "profile": bm._profile_of(corpus, d.entity_key),
            "title": d.title,
        }
        for k in NEW_RULES
        for d in detections[k]
        if not any(_matches(d.entity_key, a) for a in attacker_entities)
    ]
    return {
        "seed": seed,
        "scenarios": per_scenario,
        "misses": misses,
        "new_rule_alerts_on_benign": benign_alerts,
    }


def run_evaluation(seeds: Sequence[int] = DEFAULT_SEEDS, days: int = EVAL_DAYS) -> dict[str, Any]:
    runs = [run_seed(s, days) for s in seeds]
    summary: dict[str, Any] = {}
    for scenario in SCENARIOS:
        rows = [r["scenarios"][scenario.name] for r in runs]
        total = sum(r["attackers"] for r in rows)
        expected = sum(r["detected_by_expected_new_rule"] for r in rows)
        summary[scenario.name] = {
            "description": scenario.description,
            "expected_rules": list(scenario.expected),
            "expected_miss": scenario.expected_miss,
            "attackers": total,
            "recall_expected_new_rule": round(expected / total, 3),
            "recall_expected_ci_95": wilson(expected, total),
            "per_seed_recall": [
                round(r["detected_by_expected_new_rule"] / r["attackers"], 3) for r in rows
            ],
            "detected_by_any_new_rule": sum(r["detected_by_any_new_rule"] for r in rows),
            "detected_by_original_rules": sum(r["detected_by_original_rules"] for r in rows),
            "detected_by_nothing": sum(r["detected_by_nothing"] for r in rows),
        }
    return {
        "data_kind": DATA_KIND,
        "notice": NOTICE,
        "protocol": {
            "seeds": list(seeds),
            "days": days,
            "attackers_per_scenario_per_seed": ATTACKERS_PER_SCENARIO,
            "rule_params": "shipped defaults (never tuned to this data)",
            "benign_corpus": "standard (benchmark.generate_benign)",
            "recall": "attacker entity alerted by an expected new rule, any time in the run",
        },
        "scenarios": summary,
        "missed_attackers": [
            {"seed": r["seed"], **m}
            for r in runs
            for m in r["misses"]
            if not next(sc for sc in SCENARIOS if sc.name == m["scenario"]).expected_miss
        ],  # unexpected misses only; designed misses are listed in the scenario table
        "new_rule_alerts_on_benign": [
            {"seed": r["seed"], **a} for r in runs for a in r["new_rule_alerts_on_benign"]
        ],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Synthetic low-and-slow attack evaluation")
    parser.add_argument("--seeds", type=int, default=len(DEFAULT_SEEDS))
    parser.add_argument("--days", type=int, default=EVAL_DAYS)
    args = parser.parse_args(argv)
    seeds = (
        DEFAULT_SEEDS[: args.seeds]
        if args.seeds <= len(DEFAULT_SEEDS)
        else tuple(range(11, 11 + 11 * args.seeds, 11))
    )
    print(json.dumps(run_evaluation(seeds, args.days), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
