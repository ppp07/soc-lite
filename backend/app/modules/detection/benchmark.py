"""Benign-traffic false-positive baseline for the rule engine (SYNTHETIC).

Generates a seeded, entirely *benign* corpus and replays the detection rules over it on a
15-minute run schedule, counting the alerts they would raise. Because nothing in the corpus is an
attack, every alert is a false positive *on this simulated traffic*. The corpus deliberately
includes awkward-but-legitimate behaviour (typo bursts, password-expiry Mondays, credential
retry storms, shared NAT egress, a vulnerability scanner, roaming users) because that is where
rules get noisy.

This measures noise against traffic the authors wrote. It says nothing about false-positive rates
on a real network, and it is not accuracy evidence. Pure: no database, network or clock.

    python -m app.modules.detection.benchmark [--seed N] [--days N]
"""

import argparse
import json
import math
import random
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from app.modules.detection.normalization import IpScope, NormalizedEvent
from app.modules.detection.rules import ALL_RULES
from app.modules.detection.rules.base import Detection, Rule, RuleSkipped, ScanProfile
from app.modules.detection.service import fingerprint_for
from app.modules.events.schemas import Category, Outcome, Severity

DATA_KIND = "synthetic_benign"
NOTICE = (
    "SYNTHETIC benign traffic written by the project authors. Every alert here is a false "
    "positive on this simulated corpus only; it is not a real-world false-positive rate and not "
    "evidence of production accuracy."
)
DEFAULT_SEED = 20_261_210
DEFAULT_DAYS = 14
RUN_STEP = timedelta(minutes=15)  # how often the simulated scheduler runs detection
HORIZON_STEP = timedelta(hours=1)  # the long-horizon rules are re-evaluated hourly (they are slow)
SLACK = timedelta(seconds=900)  # mirrors detection_lookback_slack_seconds default
WARMUP_DAYS = 7  # first week only builds baselines; alerts are counted afterwards
EPOCH = datetime(2026, 1, 5, tzinfo=UTC)  # a Monday


@dataclass(frozen=True, slots=True)
class HostProfile:
    name: str
    count: int
    peak_per_hour: float
    fail_rate: float
    deny_rate: float
    users: int  # distinct accounts behind this one source IP
    apps: tuple[str, ...]
    destinations: int
    scope: IpScope = IpScope.PRIVATE


PROFILES: tuple[HostProfile, ...] = (
    HostProfile("workstation", 10, 20, 0.03, 0.01, 1, ("idp", "webapp"), 3),
    HostProfile("web_client", 8, 40, 0.01, 0.03, 1, ("webapp",), 2),
    HostProfile("service_account", 5, 60, 0.005, 0.0, 1, ("idp",), 4),
    HostProfile("vpn_gateway", 2, 120, 0.06, 0.01, 8, ("vpn", "idp"), 5),
    HostProfile("nat_egress", 2, 150, 0.05, 0.02, 25, ("webapp", "idp"), 6),
    HostProfile("admin_jump_host", 3, 30, 0.08, 0.02, 3, ("sshd", "idp"), 6),
    HostProfile("vuln_scanner", 1, 6, 0.0, 0.0, 1, ("scanner",), 4),
    HostProfile("chatty_collector", 2, 120, 0.0, 0.0, 1, ("collector",), 2),
)
# One account each, logging in from a small pool of public/mobile IPs. "frequent" rotates address
# hourly (aggressive); "mild" stays on one address per day with rare handoffs (more typical).
ROAMING_KINDS = ("roaming_mild", "roaming_mild", "roaming_mild",
                 "roaming_frequent", "roaming_frequent", "roaming_frequent")  # fmt: skip


def _diurnal(moment: datetime) -> float:
    """Business-hours load; weekends are quiet."""
    base = 0.15 + 1.0 * max(0.0, 1 - abs(moment.hour - 13) / 7)
    return base * (0.3 if moment.weekday() >= 5 else 1.0)


class _Corpus:
    def __init__(self) -> None:
        self.events: list[NormalizedEvent] = []
        self.ip_profile: dict[str, str] = {}
        self.user_profile: dict[str, str] = {}
        self._n = 0

    def add(
        self, ip: str, when: datetime, *, fail: bool, deny: bool, user: str | None,
        dest: str | None, app: str, severity: Severity, scope: IpScope = IpScope.PRIVATE,
    ) -> None:  # fmt: skip
        self._n += 1
        auth = not deny
        self.events.append(
            NormalizedEvent(
                id=f"bn-{self._n}",
                timestamp=when,
                category=Category.AUTHENTICATION if auth else Category.NETWORK,
                action="login" if auth else "connection_denied",
                outcome=Outcome.FAILURE if (fail or deny) else Outcome.SUCCESS,
                severity=severity,
                source_ip=ip,
                source_scope=scope,
                destination_ip=dest,
                source_app=app,
                username=user if auth else None,
                http_status=403 if deny else None,
                is_failed_auth=auth and fail,
                is_successful_auth=auth and not fail,
                is_denied=deny,
            )
        )


def _poisson(rng: random.Random, lam: float) -> int:
    if lam <= 0:
        return 0
    if lam > 30:  # normal approximation keeps this fast and deterministic
        return max(0, round(rng.gauss(lam, math.sqrt(lam))))
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


def _dest(rng: random.Random, n: int) -> str:
    return f"10.9.0.{rng.randrange(n) + 1}"


def _at(rng: random.Random, start: datetime, seconds: float) -> datetime:
    return start + timedelta(seconds=rng.uniform(0, seconds))


def _baseline(rng: random.Random, c: _Corpus, ip: str, p: HostProfile, users: list[str],
              hours: int) -> None:  # fmt: skip
    for h in range(hours):
        start = EPOCH + timedelta(hours=h)
        for _ in range(_poisson(rng, p.peak_per_hour * _diurnal(start))):
            c.add(
                ip, _at(rng, start, 3600),
                fail=rng.random() < p.fail_rate, deny=rng.random() < p.deny_rate,
                user=rng.choice(users), dest=_dest(rng, p.destinations),
                app=rng.choice(p.apps), severity=Severity.INFO, scope=p.scope,
            )  # fmt: skip


def _typo_bursts(rng: random.Random, c: _Corpus, ip: str, user: str, days: int) -> None:
    """A human mistypes a password a few times, then gets in."""
    for d in range(days):
        if rng.random() < 0.5:
            t = EPOCH + timedelta(days=d, hours=rng.uniform(8, 18))
            for i in range(rng.randint(2, 6)):
                c.add(ip, t + timedelta(seconds=i * rng.uniform(3, 12)), fail=True, deny=False,
                      user=user, dest=_dest(rng, 3), app="idp", severity=Severity.INFO)  # fmt: skip
            c.add(ip, t + timedelta(seconds=90), fail=False, deny=False, user=user,
                  dest=_dest(rng, 3), app="idp", severity=Severity.INFO)  # fmt: skip


def _expiry_monday(rng: random.Random, c: _Corpus, ip: str, user: str, days: int) -> None:
    """Monday 09:00: an expired password is retried over a few minutes before a reset."""
    for d in range(0, days, 7):
        if rng.random() < 0.5:
            t = EPOCH + timedelta(days=d, hours=9, minutes=rng.uniform(0, 20))
            for _ in range(rng.randint(6, 12)):
                c.add(ip, _at(rng, t, 240), fail=True, deny=False, user=user, dest=_dest(rng, 3),
                      app="idp", severity=Severity.INFO)  # fmt: skip


def _retry_storm(rng: random.Random, c: _Corpus, ip: str, user: str, days: int) -> None:
    """A rotated service credential: the job retries failing logins for a few minutes."""
    for d in range(days):
        if rng.random() < 0.04:
            t = EPOCH + timedelta(days=d, hours=rng.uniform(0, 23))
            for _ in range(rng.randint(25, 60)):
                c.add(ip, _at(rng, t, 180), fail=True, deny=False, user=user, dest=_dest(rng, 4),
                      app="idp", severity=Severity.INFO)  # fmt: skip


def _scan_nights(rng: random.Random, c: _Corpus, ip: str, days: int) -> None:
    """The internal vulnerability scanner hits many closed ports and gets denied."""
    for d in range(days):
        if rng.random() < 0.3:
            t = EPOCH + timedelta(days=d, hours=2, minutes=rng.uniform(0, 30))
            for _ in range(rng.randint(150, 400)):
                c.add(ip, _at(rng, t, 300), fail=False, deny=True, user=None,
                      dest=_dest(rng, 200), app="scanner", severity=Severity.LOW)  # fmt: skip


def _collector_spikes(rng: random.Random, c: _Corpus, ip: str, user: str, days: int) -> None:
    for d in range(days):
        # Random spikes, plus one guaranteed inside the evaluated period so the rule is exercised.
        if rng.random() < 0.1 or d == WARMUP_DAYS + 2:
            t = EPOCH + timedelta(days=d, hours=rng.uniform(0, 23))
            for _ in range(rng.randint(350, 900)):
                c.add(ip, _at(rng, t, 55), fail=False, deny=False, user=user,
                      dest=_dest(rng, 2), app="collector", severity=Severity.INFO)  # fmt: skip


def _roaming(
    rng: random.Random, c: _Corpus, user: str, pool: list[str], days: int, kind: str
) -> None:
    """One account moving between home, mobile and office addresses (plus a new device late)."""
    new_device = f"198.18.{rng.randrange(200, 250)}.{rng.randrange(1, 250)}"
    new_device_day = rng.randint(max(WARMUP_DAYS + 1, 1), max(days - 1, WARMUP_DAYS + 1))
    adds_device = rng.random() < 0.5
    for h in range(days * 24):
        start = EPOCH + timedelta(hours=h)
        for _ in range(_poisson(rng, 6 * _diurnal(start))):
            when = _at(rng, start, 3600)
            ips = pool if not (adds_device and when >= EPOCH + timedelta(days=new_device_day)) \
                else [*pool, new_device]  # fmt: skip
            # frequent: the address changes with the hour (handoffs mid-hour 25% of the time);
            # mild: one address per day, a handoff to another one only 5% of the time.
            if kind == "roaming_frequent":
                ip = ips[(h + (rng.random() < 0.25)) % len(ips)]
            else:
                ip = ips[(h // 24 + (rng.random() < 0.05)) % len(ips)]
            c.add(ip, when, fail=rng.random() < 0.02, deny=False, user=user, dest=_dest(rng, 3),
                  app="idp", severity=Severity.INFO, scope=IpScope.GLOBAL)  # fmt: skip
            c.user_profile[user] = kind
            c.ip_profile[ip] = kind


def _extended(rng: random.Random, c: _Corpus, days: int) -> None:
    """Hard cases aimed at the long-horizon rules (appended last: the standard corpus is unchanged).

    - campus_nat: 80 accounts behind one egress IP with a few percent failures (spray look-alike)
    - batch_client: one shared service account used from 12 hosts (distributed look-alike)
    - misconfigured_probe: a monitor retrying a stale credential every ~15 minutes, all day. This
      one is a *legitimate* slow-brute-force look-alike that a real analyst might still want
      flagged; it is counted as a benign alert here because nothing malicious is happening.
    """
    host = 0
    for p, shared in (
        (HostProfile("campus_nat", 2, 40, 0.03, 0.01, 80, ("webapp", "idp"), 6), None),
        (HostProfile("batch_client", 12, 20, 0.02, 0.0, 1, ("idp",), 3), "svc-batch"),
    ):
        for _ in range(p.count):
            host += 1
            ip = f"10.30.{host // 250}.{host % 250 + 1}"
            users = [shared] if shared else [f"{p.name}-{host}-u{i}" for i in range(p.users)]
            c.ip_profile[ip] = p.name
            for u in users:
                c.user_profile[u] = p.name
            _baseline(rng, c, ip, p, users, days * 24)
    for i in range(2):
        host += 1
        ip = f"10.30.0.{host + 100}"
        user = f"probe-{i}"
        c.ip_profile[ip] = "misconfigured_probe"
        c.user_profile[user] = "misconfigured_probe"
        t = EPOCH + timedelta(minutes=rng.uniform(0, 15))
        while t < EPOCH + timedelta(days=days):
            c.add(ip, t, fail=True, deny=False, user=user, dest=_dest(rng, 1), app="idp",
                  severity=Severity.INFO)  # fmt: skip
            t += timedelta(minutes=rng.uniform(12, 18))


def generate_benign(
    seed: int = DEFAULT_SEED, days: int = DEFAULT_DAYS, *, extended: bool = False
) -> _Corpus:
    rng = random.Random(seed)  # noqa: S311 - deterministic simulation, not security
    c = _Corpus()
    host = 0
    for p in PROFILES:
        for _ in range(p.count):
            host += 1
            ip = f"10.20.{host // 250}.{host % 250 + 1}"
            users = [f"{p.name}-{host}-u{i}" for i in range(p.users)]
            c.ip_profile[ip] = p.name
            for u in users:
                c.user_profile[u] = p.name
            _baseline(rng, c, ip, p, users, days * 24)
            if p.name == "workstation":
                _typo_bursts(rng, c, ip, users[0], days)
                _expiry_monday(rng, c, ip, users[0], days)
            elif p.name == "admin_jump_host":
                _typo_bursts(rng, c, ip, users[0], days)
            elif p.name == "service_account":
                _retry_storm(rng, c, ip, users[0], days)
            elif p.name == "vuln_scanner":
                _scan_nights(rng, c, ip, days)
            elif p.name == "chatty_collector":
                _collector_spikes(rng, c, ip, users[0], days)
    for r, kind in enumerate(ROAMING_KINDS):
        pool = [f"198.18.{r + 1}.{i + 10}" for i in range(3)]
        _roaming(rng, c, f"roamer-{r}", pool, days, kind)
    if extended:
        _extended(rng, c, days)
    c.events = [e for e in c.events if e.timestamp < EPOCH + timedelta(days=days)]
    c.events.sort(key=lambda e: (e.timestamp, e.id))
    return c


def _profile_of(corpus: _Corpus, entity_key: str) -> str:
    for part in entity_key.split("|"):
        kind, _, value = part.partition(":")
        mapping = corpus.ip_profile if kind == "ip" else corpus.user_profile
        if value in mapping:
            return mapping[value]
    return "unknown"


def replay(
    rule: Rule[Any], events: Sequence[NormalizedEvent], days: int
) -> tuple[dict[str, Detection], int]:
    """Run ``rule`` on a schedule over its own lookback. Returns (alerts, skipped evaluations).

    Original rules: every RUN_STEP, one alert per (rule, entity, epoch window bucket), as before.
    Long-horizon rules: every HORIZON_STEP; detections of the same entity whose time ranges
    touch (within one window) are one alert, which is how the service merges a continuing attack.
    """
    params = rule.default_params()
    span = rule.lookback(params) + SLACK
    horizon = rule.scan_profile is ScanProfile.AUTH_HORIZON
    step = HORIZON_STEP if horizon else RUN_STEP
    times = [e.timestamp for e in events]
    seen: dict[str, Detection] = {}
    chains: dict[str, tuple[str, datetime]] = {}  # entity -> (alert key, last_seen)
    skipped = 0
    now = EPOCH + timedelta(days=WARMUP_DAYS)
    end = EPOCH + timedelta(days=days)
    while now <= end:
        lo, hi = bisect_left(times, now - span), bisect_right(times, now)
        window = [
            e for e in events[lo:hi] if rule.categories is None or e.category in rule.categories
        ]
        try:
            detections = rule.evaluate(window, params, now)
        except RuleSkipped:
            skipped += 1
            detections = []
        for d in detections:
            if not horizon:
                seen.setdefault(fingerprint_for(d), d)
                continue
            chain = chains.get(d.entity_key)
            if chain is not None and d.first_seen <= chain[1] + d.window:
                key = chain[0]
                chains[d.entity_key] = (key, max(chain[1], d.last_seen))
            else:
                key = f"{d.entity_key}#{len(chains)}-{now.isoformat()}"
                chains[d.entity_key] = (key, d.last_seen)
            seen[key] = d  # keep the latest view of the alert
        now += step
    return seen, skipped


def run_baseline(
    seed: int = DEFAULT_SEED, days: int = DEFAULT_DAYS, *, extended: bool = False
) -> dict[str, Any]:
    if days <= WARMUP_DAYS:
        msg = f"days must exceed the {WARMUP_DAYS}-day warm-up"
        raise ValueError(msg)
    corpus = generate_benign(seed, days, extended=extended)
    hosts = len(corpus.ip_profile)
    host_days = hosts * (days - WARMUP_DAYS)
    rules: dict[str, Any] = {}
    for rule in ALL_RULES:
        alerts, skipped_evals = replay(rule, corpus.events, days)
        by_profile = Counter(_profile_of(corpus, d.entity_key) for d in alerts.values())
        rules[rule.key] = {
            "enabled_by_default": rule.enabled_by_default,
            "skipped_evaluations": skipped_evals,
            "alerts": len(alerts),
            "alerts_per_100_host_days": round(100 * len(alerts) / host_days, 2),
            "by_severity": dict(sorted(Counter(d.severity.value for d in alerts.values()).items())),
            "by_profile": dict(sorted(by_profile.items())),
            "examples": sorted({d.title for d in alerts.values()})[:3],
        }
    total = sum(r["alerts"] for r in rules.values())
    shipped_on = sum(r["alerts"] for r in rules.values() if r["enabled_by_default"])
    return {
        "data_kind": DATA_KIND,
        "notice": NOTICE,
        "protocol": {
            "seed": seed,
            "days": days,
            "warmup_days": WARMUP_DAYS,
            "extended_corpus": extended,
            "run_step_minutes": int(RUN_STEP.total_seconds() // 60),
            "horizon_rules_run_step_minutes": int(HORIZON_STEP.total_seconds() // 60),
            "lookback_slack_seconds": int(SLACK.total_seconds()),
            "rule_params": "shipped defaults",
            "dedup": (
                "original rules: one alert per (rule, entity, epoch window bucket); long-horizon "
                "rules: touching detections of one entity are one alert (continuing attack)"
            ),
        },
        "corpus": {
            "events": len(corpus.events),
            "sources": hosts,
            "events_by_profile": dict(
                sorted(
                    Counter(
                        corpus.ip_profile.get(e.source_ip, "unknown") for e in corpus.events
                    ).items()
                )
            ),
            "evaluated_host_days": host_days,
        },
        "rules": rules,
        "total_false_positive_alerts": total,
        "alerts_from_rules_enabled_by_default": shipped_on,
        "alerts_from_long_horizon_rules": total - shipped_on,
    }


def render(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0] if __doc__ else "")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--days", type=int, default=DEFAULT_DAYS)
    parser.add_argument("--extended", action="store_true", help="add long-horizon hard cases")
    args = parser.parse_args(argv)
    print(render(run_baseline(args.seed, args.days, extended=args.extended)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
