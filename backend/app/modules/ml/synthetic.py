"""SYNTHETIC security-event generator for training demos and evaluation.

THIS IS NOT REAL ATTACK DATA. Every event is produced by a seeded random process whose
"benign" profiles and "attack" scenarios were written by the authors of this project. Metrics
computed on it measure how well the model separates *these* simulated patterns, and nothing
more: they say nothing about accuracy on a real network. docs/ml-anomaly-detection.md repeats
this, and the stored model manifest and every ML alert say whether a model saw synthetic data.

Leakage control: the training set and the evaluation set are generated from disjoint entity
(source IP) pools, with the evaluation period starting after the training period ends.
"""

import random
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from app.modules.detection.normalization import IpScope, NormalizedEvent
from app.modules.events.schemas import Category, Outcome, Severity

SCENARIOS = ("brute_force", "password_spray", "denied_scan", "volume_burst", "low_and_slow")
_APPS = ("sshd", "webapp", "vpn", "firewall", "idp")


@dataclass(frozen=True, slots=True)
class Profile:
    """A benign behaviour pattern: events per window and the mix of what they look like."""

    name: str
    mean_events: float
    fail_rate: float
    deny_rate: float
    users: int
    apps: tuple[str, ...]
    destinations: int


BENIGN_PROFILES = (
    Profile("workstation", 12, 0.04, 0.01, 1, ("idp", "webapp"), 3),
    Profile("web_client", 25, 0.01, 0.03, 1, ("webapp",), 2),
    Profile("service_account", 40, 0.005, 0.0, 1, ("idp",), 4),
    Profile("vpn_gateway", 30, 0.06, 0.01, 8, ("vpn", "idp"), 5),
    Profile("admin_jump_host", 18, 0.08, 0.02, 3, ("sshd", "idp"), 6),
)


@dataclass(frozen=True, slots=True)
class Attack:
    name: str
    events: tuple[int, int]
    fail_rate: float
    deny_rate: float
    users: int
    destinations: int
    severity: Severity
    burst: bool = True  # concentrated in time; low-and-slow attacks are spread out


ATTACKS = {
    "brute_force": Attack("brute_force", (80, 200), 0.97, 0.0, 2, 1, Severity.HIGH),
    "password_spray": Attack("password_spray", (60, 150), 0.9, 0.0, 40, 1, Severity.HIGH),
    "denied_scan": Attack("denied_scan", (80, 250), 0.0, 0.9, 1, 60, Severity.MEDIUM),
    "volume_burst": Attack("volume_burst", (300, 800), 0.1, 0.1, 5, 25, Severity.MEDIUM),
    # Deliberately subtle: close to benign. A model that misses these is behaving honestly.
    "low_and_slow": Attack("low_and_slow", (14, 24), 0.3, 0.05, 2, 4, Severity.LOW, burst=False),
}


@dataclass(frozen=True, slots=True)
class LabelledWindow:
    entity_key: str
    window_start: datetime
    label: str  # "benign" or a scenario name


@dataclass(slots=True)
class SyntheticSet:
    events: list[NormalizedEvent]
    labels: dict[tuple[str, datetime], str] = field(default_factory=dict)
    entities: frozenset[str] = frozenset()

    def label_of(self, entity_key: str, window_start: datetime) -> str:
        return self.labels.get((entity_key, window_start), "benign")


def _event(
    n: int,
    ip: str,
    when: datetime,
    *,
    fail: bool,
    deny: bool,
    user: str,
    dest: str,
    app: str,
    severity: Severity,
    tag: str,
) -> NormalizedEvent:
    category = Category.AUTHENTICATION if (fail or not deny) else Category.NETWORK
    return NormalizedEvent(
        id=f"{tag}-{ip}-{n}",
        timestamp=when,
        category=category,
        action="login" if category is Category.AUTHENTICATION else "connection_denied",
        outcome=Outcome.FAILURE if (fail or deny) else Outcome.SUCCESS,
        severity=severity,
        source_ip=ip,
        source_scope=IpScope.PRIVATE,
        destination_ip=dest,
        source_app=app,
        username=user if category is Category.AUTHENTICATION else None,
        http_status=403 if deny else None,
        is_failed_auth=fail,
        is_successful_auth=not fail and not deny and category is Category.AUTHENTICATION,
        is_denied=deny,
    )


@dataclass(frozen=True, slots=True)
class Mix:
    """What one window of events from one source looks like."""

    count: int
    fail_rate: float
    deny_rate: float
    users: int
    apps: tuple[str, ...]
    destinations: int
    severity: Severity
    burst: bool  # attacks cluster in the first fifth of the window


def _emit(rng: random.Random, out: list[NormalizedEvent], ip: str, start: datetime,
          window: timedelta, mix: Mix, tag: str) -> None:  # fmt: skip
    span = window.total_seconds()
    for i in range(mix.count):
        offset = rng.uniform(0, span * (0.2 if mix.burst else 1.0))
        dest = rng.randrange(mix.destinations)
        out.append(
            _event(
                len(out),
                ip,
                start + timedelta(seconds=min(offset, span - 1)),
                fail=rng.random() < mix.fail_rate,
                deny=rng.random() < mix.deny_rate,
                user=f"user{rng.randrange(mix.users)}",
                dest=f"10.9.{dest // 250}.{dest % 250 + 1}",
                app=rng.choice(mix.apps),
                severity=mix.severity,
                tag=f"{tag}{i}",
            )
        )


def _attack_mix(rng: random.Random, spec: Attack) -> Mix:
    return Mix(
        count=rng.randint(*spec.events),
        fail_rate=spec.fail_rate,
        deny_rate=spec.deny_rate,
        users=spec.users,
        apps=("idp",),
        destinations=spec.destinations,
        severity=spec.severity,
        burst=spec.burst,
    )


def _diurnal(start: datetime) -> float:
    """Business-hours activity is higher than night-time (0.4x to 1.4x)."""
    return 0.4 + 1.0 * max(0.0, 1 - abs(start.hour - 13) / 8)


def generate(
    *,
    seed: int,
    start: datetime,
    windows: int,
    window: timedelta,
    benign_entities: int,
    ip_prefix: str,
    attack_scenarios: Sequence[str] = (),
    attacks_per_scenario: int = 0,
    compromised_windows: int = 0,
) -> SyntheticSet:
    """Benign traffic for ``benign_entities`` hosts over ``windows`` windows, plus attacks.

    Attack entities get their own IPs (``198.51.100.x``, disjoint from every benign pool). With
    ``compromised_windows`` > 0, that many randomly chosen benign-host windows turn into a
    brute-force or denied-scan window, so attacks also arrive on hosts with a normal history.
    """
    if int(start.timestamp()) % int(window.total_seconds()) != 0:
        msg = "start must be aligned to the window size"
        raise ValueError(msg)
    rng = random.Random(seed)  # noqa: S311 - deterministic simulation, not security
    out: list[NormalizedEvent] = []
    labels: dict[tuple[str, datetime], str] = {}
    hosts = [
        (f"{ip_prefix}.{i + 1}", BENIGN_PROFILES[i % len(BENIGN_PROFILES)])
        for i in range(benign_entities)
    ]
    for w in range(windows):
        w_start = start + w * window
        for ip, profile in hosts:
            mean = profile.mean_events * _diurnal(w_start)
            mix = Mix(
                count=max(1, int(rng.gauss(mean, profile.mean_events * 0.25))),
                fail_rate=profile.fail_rate,
                deny_rate=profile.deny_rate,
                users=profile.users,
                apps=profile.apps,
                destinations=profile.destinations,
                severity=Severity.INFO,
                burst=False,
            )
            _emit(rng, out, ip, w_start, window, mix, "b")
    attackers = 0
    for name in attack_scenarios:
        for _ in range(attacks_per_scenario):
            attackers += 1
            ip = f"198.51.100.{attackers}"
            w_start = start + rng.randrange(windows) * window
            _emit(rng, out, ip, w_start, window, _attack_mix(rng, ATTACKS[name]), f"a{name}")
            labels[(f"ip:{ip}", w_start)] = name
    for _ in range(compromised_windows):
        ip, _profile = rng.choice(hosts)
        w_start = start + rng.randrange(windows) * window
        spec = ATTACKS[rng.choice(("brute_force", "denied_scan"))]
        _emit(rng, out, ip, w_start, window, _attack_mix(rng, spec), f"c{spec.name}")
        labels[(f"ip:{ip}", w_start)] = spec.name
    entities = frozenset({f"ip:{ip}" for ip, _p in hosts} | {k[0] for k in labels})
    out.sort(key=lambda e: (e.timestamp, e.id))
    return SyntheticSet(out, labels, entities)
