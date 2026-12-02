"""SYNTHETIC v2 event generator for ML evaluation (Batch 4, stage 1).

THIS IS NOT REAL ATTACK DATA. Every event comes from a seeded random process whose benign
behaviour and attack scenarios were written by the authors of this project. Metrics computed on
it describe how a detector separates *these* simulated patterns and nothing more.

Why a second generator: ``synthetic.py`` (v1) is the documented, reproducible basis of the stored
model manifest and ``ml-train --data synthetic``. It is left untouched. v2 adds what v1 cannot
show: parameter sweeps, attacks spread over many windows, attacks diluted by NAT, distributed or
shared-account attacks the per-IP model is structurally blind to, harder benign traffic, and an
explicit choice of attack event severity (see ``SeverityMode``).

Design rules
- Pure and deterministic: no clock, database, network or model. Same inputs, same events, across
  processes and ``PYTHONHASHSEED`` values (random streams are derived with SHA-256, never
  ``hash()``).
- Independent streams: every component (a benign host, an attack) draws from its own stream
  named by what it is, so adding a scenario never changes any other component's events.
- Leakage control (as in v1): training and evaluation use disjoint entities and the evaluation
  period starts after the training period ends. ``assert_no_leakage`` enforces it.
- Every event id starts with its component (``b:`` benign host, ``h:`` hard benign host,
  ``a:`` attack, ``n:`` benign companion traffic of a NAT attack), so labels can be audited.
"""

import hashlib
import math
import random
from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Literal

from app.modules.detection.normalization import IpScope, NormalizedEvent
from app.modules.events.schemas import Category, Outcome, Severity
from app.modules.ml.synthetic import ATTACKS, BENIGN_PROFILES, Profile

DATA_KIND = "synthetic_v2"
NOTICE = (
    "SYNTHETIC data written by this project's authors. It shows how a detector separates these "
    "simulated patterns; it says nothing about accuracy, precision, recall or false-positive "
    "rates on a real network."
)
EPOCH = datetime(2026, 1, 5, 0, 0, tzinfo=UTC)  # a Monday, aligned to every supported window
MAX_PER_CELL = 64  # attacks per (family, level): bounds the address space used
MAX_BENIGN_HOSTS = 200
MAX_HARD_PER_CATEGORY = 7
HARD_HOST_OFFSET = 200  # hard benign hosts use .201 and up inside the benign /24

SeverityMode = Literal["benign_like", "as_v1"]
Timing = Literal["uniform", "burst"]
BENIGN = "benign"  # category of an ordinary window


# --- deterministic randomness ------------------------------------------------------------------


def stream(seed: int, *parts: str) -> random.Random:
    """A random stream named by ``parts``: independent of every other name, stable across runs."""
    digest = hashlib.sha256(":".join([str(seed), *parts]).encode()).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))  # noqa: S311 - simulation, not security


# --- labels ------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class WindowLabel:
    kind: Literal["benign", "attack"]
    category: str  # BENIGN, a hard-benign category, or an attack family
    attack_id: str | None = None
    level: str | None = None

    @property
    def is_attack(self) -> bool:
        return self.kind == "attack"


TYPICAL_BENIGN = WindowLabel("benign", BENIGN)


@dataclass(frozen=True, slots=True)
class AttackRecord:
    attack_id: str
    family: str
    level: str
    entities: tuple[str, ...]  # "ip:..." keys of every source that carried attack events
    windows: tuple[tuple[str, datetime], ...]  # (entity_key, window_start) labelled attack
    victim_user: str | None = None


@dataclass(slots=True)
class SyntheticSetV2:
    events: list[NormalizedEvent]
    labels: dict[tuple[str, datetime], WindowLabel]
    attacks: dict[str, AttackRecord]
    benign_entities: frozenset[str]  # typical + hard benign hosts
    attacker_entities: frozenset[str]  # sources that exist only to attack
    start: datetime
    window: timedelta
    windows: int
    severity_mode: SeverityMode
    hard_benign_per_category: int = 0
    meta: dict[str, str] = field(default_factory=dict)

    @property
    def entities(self) -> frozenset[str]:
        return self.benign_entities | self.attacker_entities

    def label_of(self, entity_key: str, window_start: datetime) -> WindowLabel:
        return self.labels.get((entity_key, window_start), TYPICAL_BENIGN)


# --- event construction ------------------------------------------------------------------------


class _Sink:
    """Collects the events of one component; ids are ``<component>/<n>``."""

    def __init__(self, component: str) -> None:
        self.component = component
        self.events: list[NormalizedEvent] = []

    def add(
        self,
        ip: str,
        when: datetime,
        *,
        fail: bool,
        deny: bool,
        user: str,
        dest: str,
        app: str,
        severity: Severity,
        scope: IpScope = IpScope.PRIVATE,
    ) -> None:
        category = Category.AUTHENTICATION if (fail or not deny) else Category.NETWORK
        auth = category is Category.AUTHENTICATION
        self.events.append(
            NormalizedEvent(
                id=f"{self.component}/{len(self.events)}",
                timestamp=when,
                category=category,
                action="login" if auth else "connection_denied",
                outcome=Outcome.FAILURE if (fail or deny) else Outcome.SUCCESS,
                severity=severity,
                source_ip=ip,
                source_scope=scope,
                destination_ip=dest,
                source_app=app,
                username=user if auth else None,
                http_status=403 if deny else None,
                is_failed_auth=fail and auth,
                is_successful_auth=auth and not fail,
                is_denied=deny,
            )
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
    severity: Severity = Severity.INFO
    spread: float = 1.0  # fraction of the window the events are spread over (small = a burst)
    user_prefix: str = "u"
    scope: IpScope = IpScope.PRIVATE
    fixed_user: str | None = None  # every event carries exactly this account name


def _dest(k: int) -> str:
    return f"10.9.{k // 250}.{k % 250 + 1}"


def _emit(
    rng: random.Random, sink: _Sink, ip: str, w_start: datetime, window: timedelta, mix: Mix
) -> None:
    span = window.total_seconds()
    for _ in range(max(0, mix.count)):
        offset = min(rng.uniform(0, span * mix.spread), span - 1)
        sink.add(
            ip,
            w_start + timedelta(seconds=offset),
            fail=rng.random() < mix.fail_rate,
            deny=rng.random() < mix.deny_rate,
            user=mix.fixed_user or f"{mix.user_prefix}{rng.randrange(max(1, mix.users))}",
            dest=_dest(rng.randrange(max(1, mix.destinations))),
            app=rng.choice(mix.apps),
            severity=mix.severity,
            scope=mix.scope,
        )


@dataclass(frozen=True, slots=True)
class Shift:
    """A change in ordinary (benign) behaviour, for drift and sensitivity experiments.

    The defaults describe the unshifted world, so ``Shift()`` changes nothing.
    """

    volume_scale: float = 1.0  # every host's event volume
    fail_scale: float = 1.0  # every host's authentication failure rate
    peak_hour: int = 13  # hour of day with the most activity (13 = as trained)
    daily_growth: float = 0.0  # volume grows by this fraction per elapsed day, compounded
    new_population_fraction: float = 0.0  # share of hosts that are of a type unseen in training

    def __post_init__(self) -> None:
        if self.volume_scale <= 0 or self.fail_scale < 0:
            msg = "volume_scale must be positive and fail_scale non-negative"
            raise ValueError(msg)
        if not 0 <= self.peak_hour < 24:
            msg = "peak_hour must be between 0 and 23"
            raise ValueError(msg)
        if not 0.0 <= self.daily_growth <= 1.0:
            msg = "daily_growth must be between 0 and 1"
            raise ValueError(msg)
        if not 0.0 <= self.new_population_fraction <= 1.0:
            msg = "new_population_fraction must be between 0 and 1"
            raise ValueError(msg)


IncidentKind = Literal["credential_outage", "deployment"]


@dataclass(frozen=True, slots=True)
class Incident:
    """A benign, fleet-wide event: many hosts misbehave in the same window(s).

    ``credential_outage`` is a rotated credential: affected hosts retry failing logins (the shape
    of a retry storm). ``deployment`` is a rollout: affected hosts do 3-6x their usual volume.
    """

    kind: IncidentKind
    fraction: float  # share of the typical hosts affected
    window: int  # first window index
    length: int = 1

    def __post_init__(self) -> None:
        if not 0.0 < self.fraction <= 1.0:
            msg = "fraction must be in (0, 1]"
            raise ValueError(msg)
        if self.window < 0 or self.length < 1:
            msg = "window must be non-negative and length at least 1"
            raise ValueError(msg)


def _diurnal(start: datetime, peak_hour: int = 13) -> float:
    """Business-hours activity is higher than night-time (0.4x to 1.4x)."""
    return 0.4 + 1.0 * max(0.0, 1 - abs(start.hour - peak_hour) / 8)


def _profile_mix(
    rng: random.Random,
    p: Profile,
    w_start: datetime,
    *,
    scale: float = 1.0,
    shift: Shift | None = None,
    elapsed_days: float = 0.0,
) -> Mix:
    peak = 13
    fail_rate = p.fail_rate
    if shift is not None:
        peak = shift.peak_hour
        scale = scale * shift.volume_scale * (1 + shift.daily_growth) ** elapsed_days
        fail_rate = min(1.0, p.fail_rate * shift.fail_scale)
    mean = p.mean_events * _diurnal(w_start, peak) * scale
    return Mix(
        count=max(1, int(rng.gauss(mean, p.mean_events * 0.25 * scale))),
        fail_rate=fail_rate,
        deny_rate=p.deny_rate,
        users=p.users,
        apps=p.apps,
        destinations=p.destinations,
    )


# --- hard benign traffic ------------------------------------------------------------------------

# Hosts whose whole behaviour was never seen in training (a new host population).
HARD_PROFILES: dict[str, Profile] = {
    "kiosk": Profile("kiosk", 35, 0.02, 0.01, 12, ("webapp",), 2),
    "build_server": Profile("build_server", 90, 0.0, 0.02, 2, ("sshd", "webapp"), 12),
    "nat_gateway": Profile("nat_gateway", 135, 0.05, 0.02, 25, ("webapp", "idp"), 6),
}
NEW_POPULATION = "new_population"
NAT_GATEWAY = "nat_gateway"


@dataclass(frozen=True, slots=True)
class Episode:
    """A short legitimate surge on an otherwise ordinary host."""

    base: int  # index into BENIGN_PROFILES
    windows: tuple[int, int]  # how many windows per run carry the episode
    mult: tuple[float, float] | None  # events = mean * mult, or ...
    count: tuple[int, int] | None  # ... an absolute range
    fail_rate: float
    deny_rate: float
    users: int
    destinations: tuple[int, int]
    apps: tuple[str, ...]
    spread: float = 1.0


EPISODES: dict[str, Episode] = {
    "deployment_burst": Episode(
        0, (1, 3), (3.0, 6.0), None, 0.01, 0.0, 1, (8, 15), ("idp", "webapp")
    ),
    "monday_login_surge": Episode(0, (1, 2), (2.0, 3.0), None, 0.25, 0.0, 1, (2, 4), ("idp",)),
    "retry_storm": Episode(2, (1, 2), None, (40, 80), 0.9, 0.0, 1, (2, 2), ("idp",), 0.4),
    "vuln_scan": Episode(1, (1, 2), None, (100, 250), 0.0, 0.9, 1, (40, 60), ("scanner",), 0.3),
    "chatty_collector": Episode(
        1, (1, 2), None, (300, 700), 0.0, 0.0, 1, (2, 2), ("collector",), 0.5
    ),
}
HARD_CATEGORIES: tuple[str, ...] = (NEW_POPULATION, NAT_GATEWAY, *EPISODES)


# --- generation context -------------------------------------------------------------------------


class _Build:
    def __init__(
        self,
        seed: int,
        role: str,
        start: datetime,
        windows: int,
        window: timedelta,
        severity_mode: SeverityMode,
        shift: Shift | None = None,
        attack_window: int | None = None,
    ) -> None:
        self.shift = shift
        self.forced_window = attack_window
        self.seed, self.role = seed, role
        self.start, self.windows, self.window = start, windows, window
        self.severity_mode = severity_mode
        self.sinks: list[_Sink] = []
        self.labels: dict[tuple[str, datetime], WindowLabel] = {}
        self.typical: list[tuple[str, Profile]] = []
        self.benign_counts: dict[tuple[str, int], int] = defaultdict(int)
        self.drop: set[tuple[str, int]] = set()  # (ip, window index) whose benign events go
        self.overlaps = 0  # attack windows claimed by more than one attack

    def rng(self, *parts: str) -> random.Random:
        return stream(self.seed, self.role, *parts)

    def sink(self, component: str) -> _Sink:
        s = _Sink(component)
        self.sinks.append(s)
        return s

    def w_start(self, index: int) -> datetime:
        return self.start + index * self.window

    def pick(self, rng: random.Random, span: int = 1) -> int:
        """First window of an attack ``span`` windows long (always draws, so streams stay put)."""
        first = rng.randrange(max(1, self.windows - span + 1))
        if self.forced_window is None:
            return first
        return min(self.forced_window, max(0, self.windows - span))

    def index_of(self, when: datetime) -> int:
        return int((when - self.start) / self.window)

    def severity(self, v1: Severity) -> Severity:
        return v1 if self.severity_mode == "as_v1" else Severity.INFO

    def label(self, entity: str, index: int, label: WindowLabel) -> tuple[str, datetime]:
        """Label a window. When attacks overlap, the one that sorts first by (family order,
        attack id) keeps the window, whatever order they were generated in; every attack still
        lists the window in its own record, and the overlap is counted in ``meta``."""
        key = (entity, self.w_start(index))
        current = self.labels.get(key)
        if current is not None and current.is_attack:
            self.overlaps += 1
            if _rank(current) <= _rank(label):
                return key
        self.labels[key] = label
        return key


# --- attack families ----------------------------------------------------------------------------

Builder = Callable[[_Build, random.Random, str, str, int, int], "AttackRecord"]


@dataclass(frozen=True, slots=True)
class FamilySpec:
    name: str
    description: str
    levels: tuple[str, ...]
    parameter: str  # what the level varies
    build: Builder
    gap: bool = False  # a structural blind spot of per-source-IP windows, measured not hidden
    note: str = ""


def _attacker_ip(fam: int, lvl: int, i: int) -> str:
    n = (fam * 8 + lvl) * MAX_PER_CELL + i
    return f"198.18.{n // 250}.{n % 250 + 1}"


def _scaled(count: tuple[int, int], factor: float) -> tuple[int, int]:
    lo, hi = max(1, round(count[0] * factor)), max(1, round(count[1] * factor))
    return lo, max(lo, hi)


def _v1_mix(
    b: _Build, rng: random.Random, name: str, factor: float, *, spread: float | None = None
) -> Mix:
    spec = ATTACKS[name]
    lo, hi = _scaled(spec.events, factor)
    return Mix(
        count=rng.randint(lo, hi),
        fail_rate=spec.fail_rate,
        deny_rate=spec.deny_rate,
        users=spec.users,
        apps=("idp",),
        destinations=spec.destinations,
        severity=b.severity(spec.severity),
        spread=(0.2 if spec.burst else 1.0) if spread is None else spread,
        user_prefix="t",
        scope=IpScope.GLOBAL,
    )


def _record(
    b: _Build,
    aid: str,
    family: str,
    level: str,
    entity_windows: list[tuple[str, int]],
    *,
    victim: str | None = None,
) -> AttackRecord:
    label = WindowLabel("attack", family, aid, level)
    windows = tuple(b.label(e, i, label) for e, i in entity_windows)
    ents = tuple(sorted({e for e, _ in entity_windows}))
    return AttackRecord(aid, family, level, ents, windows, victim)


def _factor(level: str) -> float:
    return float(level.removesuffix("x"))


def _intensity(name: str) -> Builder:
    def build(
        b: _Build, rng: random.Random, aid: str, level: str, fam: int, i: int
    ) -> AttackRecord:
        ip = _attacker_ip(fam, _level_index(name, level), i)
        w = b.pick(rng)
        _emit(
            rng,
            b.sink(f"a:{aid}"),
            ip,
            b.w_start(w),
            b.window,
            _v1_mix(b, rng, name, _factor(level)),
        )
        return _record(b, aid, name, level, [(f"ip:{ip}", w)])

    return build


def _subtle(b: _Build, rng: random.Random, aid: str, level: str, fam: int, i: int) -> AttackRecord:
    """A brute force whose profile is blended towards an ordinary workstation."""
    blend = float(level)
    ip = _attacker_ip(fam, _level_index("subtle_blend", level), i)
    w = b.pick(rng)
    attack = _v1_mix(b, rng, "brute_force", 1.0)
    base = BENIGN_PROFILES[0]

    def lerp(a: float, c: float) -> float:
        return a + (c - a) * blend

    mix = Mix(
        count=max(1, round(lerp(attack.count, base.mean_events * _diurnal(b.w_start(w))))),
        fail_rate=lerp(attack.fail_rate, base.fail_rate),
        deny_rate=lerp(attack.deny_rate, base.deny_rate),
        users=max(1, round(lerp(attack.users, base.users))),
        apps=("idp",),
        destinations=max(1, round(lerp(attack.destinations, base.destinations))),
        severity=attack.severity,
        spread=lerp(0.2, 1.0),
        user_prefix="t",
        scope=IpScope.GLOBAL,
    )
    _emit(rng, b.sink(f"a:{aid}"), ip, b.w_start(w), b.window, mix)
    return _record(b, aid, "subtle_blend", level, [(f"ip:{ip}", w)])


def _slow_multiwindow(
    b: _Build, rng: random.Random, aid: str, level: str, fam: int, i: int
) -> AttackRecord:
    """A guessing attack that spreads ``level`` events over every window of a day."""
    per_window = int(level)
    ip = _attacker_ip(fam, _level_index("low_and_slow_multiwindow", level), i)
    span = min(96, b.windows)
    first = b.pick(rng, span)
    sink = b.sink(f"a:{aid}")
    for w in range(first, first + span):
        k = max(1, round(rng.gauss(per_window, per_window * 0.2)))
        mix = Mix(k, 0.3, 0.05, 2, ("idp",), 4, b.severity(Severity.LOW), 1.0, "t", IpScope.GLOBAL)
        _emit(rng, sink, ip, b.w_start(w), b.window, mix)
    return _record(
        b,
        aid,
        "low_and_slow_multiwindow",
        level,
        [(f"ip:{ip}", w) for w in range(first, first + span)],
    )


def _compromised(
    b: _Build, rng: random.Random, aid: str, level: str, fam: int, i: int
) -> AttackRecord:
    """An attack on a host with a normal history; ``level`` is the attack share of the window.

    Attack events = round(benign events * share / (1 - share)), at least 1, so on a quiet window
    a small share is realised as a somewhat larger one. 100% replaces the window's benign events.
    """
    share = float(level.removesuffix("%")) / 100
    ip, _profile = b.typical[rng.randrange(len(b.typical))]
    w = b.pick(rng)
    mix = _v1_mix(b, rng, "brute_force", 1.0, spread=0.3)
    if share < 1.0:
        benign_n = b.benign_counts.get((ip, w), 0)
        mix = replace(mix, count=max(1, round(benign_n * share / (1 - share))))
    else:
        b.drop.add((ip, w))  # the whole window is the attack
    _emit(rng, b.sink(f"a:{aid}"), ip, b.w_start(w), b.window, mix)
    return _record(b, aid, "compromised_host", level, [(f"ip:{ip}", w)])


def _campaign(
    b: _Build, rng: random.Random, aid: str, level: str, fam: int, i: int
) -> AttackRecord:
    """A spray in one window followed by a guessing burst in the next, from one source."""
    ip = _attacker_ip(fam, _level_index("mixed_campaign", level), i)
    w = b.pick(rng, 2)
    sink = b.sink(f"a:{aid}")
    factor = _factor(level)
    _emit(rng, sink, ip, b.w_start(w), b.window, _v1_mix(b, rng, "password_spray", factor))
    _emit(rng, sink, ip, b.w_start(w + 1), b.window, _v1_mix(b, rng, "brute_force", factor))
    return _record(b, aid, "mixed_campaign", level, [(f"ip:{ip}", w), (f"ip:{ip}", w + 1)])


def _nat_dilution(
    b: _Build, rng: random.Random, aid: str, level: str, fam: int, i: int
) -> AttackRecord:
    """A spray from a NAT egress IP that also carries ``ratio`` times as much legitimate traffic."""
    ratio = int(level.split(":")[1])
    ip = _attacker_ip(fam, _level_index("nat_dilution", level), i)
    w = b.pick(rng)
    sink = b.sink(f"a:{aid}")
    spray = Mix(
        rng.randint(30, 60),
        0.9,
        0.0,
        20,
        ("idp",),
        1,
        b.severity(Severity.HIGH),
        1.0,
        "t",
        IpScope.GLOBAL,
    )
    _emit(rng, sink, ip, b.w_start(w), b.window, spray)
    legit = Mix(spray.count * ratio, 0.05, 0.02, 25, ("webapp", "idp"), 6, Severity.INFO, 1.0, "n")
    _emit(rng, b.sink(f"n:{aid}"), ip, b.w_start(w), b.window, legit)
    return _record(b, aid, "nat_dilution", level, [(f"ip:{ip}", w)])


def _distributed(
    b: _Build, rng: random.Random, aid: str, level: str, fam: int, i: int
) -> AttackRecord:
    """One account hit from ``level`` IPs with a few attempts each, spread over about 12h."""
    ips = int(level)
    victim = f"victim-{aid.replace(':', '-')}"
    sink = b.sink(f"a:{aid}")
    span = min(48, b.windows)
    first = b.pick(rng, span)
    entity_windows: list[tuple[str, int]] = []
    lvl = _level_index("distributed", level)
    for j in range(ips):
        n = ((lvl * MAX_PER_CELL) + i) * 100 + j
        ip = f"198.19.{n // 250}.{n % 250 + 1}"
        w = first + rng.randrange(span)
        mix = Mix(
            rng.randint(1, 3),
            1.0,
            0.0,
            1,
            ("idp",),
            1,
            b.severity(Severity.LOW),
            1.0,
            "t",
            IpScope.GLOBAL,
            victim,
        )
        _emit(rng, sink, ip, b.w_start(w), b.window, mix)
        entity_windows.append((f"ip:{ip}", w))
    return _record(b, aid, "distributed", level, entity_windows, victim=victim)


def _shared_account(
    b: _Build, rng: random.Random, aid: str, level: str, fam: int, i: int
) -> AttackRecord:
    """A shared account failing a little from each of 12 hosts for a day: nothing stands out."""
    per_window = int(level)
    hosts = rng.sample([ip for ip, _ in b.typical], k=min(12, len(b.typical)))
    span = min(24, b.windows)
    first = b.pick(rng, span)
    sink = b.sink(f"a:{aid}")
    entity_windows: list[tuple[str, int]] = []
    for ip in hosts:
        for w in range(first, first + span):
            mix = Mix(
                per_window,
                1.0,
                0.0,
                1,
                ("idp",),
                1,
                b.severity(Severity.LOW),
                1.0,
                "t",
                IpScope.PRIVATE,
                "svc-shared",
            )
            _emit(rng, sink, ip, b.w_start(w), b.window, mix)
            entity_windows.append((f"ip:{ip}", w))
    return _record(b, aid, "shared_account_low_rate", level, entity_windows, victim="svc-shared")


_INTENSITY_LEVELS = ("0.25x", "0.5x", "1x", "2x", "4x")

FAMILIES: tuple[FamilySpec, ...] = (
    FamilySpec(
        "brute_force",
        "v1 brute-force burst, event count scaled",
        _INTENSITY_LEVELS,
        "event count relative to v1 (80-200)",
        _intensity("brute_force"),
    ),
    FamilySpec(
        "password_spray",
        "v1 spray burst, event count scaled",
        _INTENSITY_LEVELS,
        "event count relative to v1 (60-150)",
        _intensity("password_spray"),
    ),
    FamilySpec(
        "denied_scan",
        "v1 denied-connection scan, event count scaled",
        _INTENSITY_LEVELS,
        "event count relative to v1 (80-250)",
        _intensity("denied_scan"),
    ),
    FamilySpec(
        "volume_burst",
        "v1 volume burst, event count scaled",
        _INTENSITY_LEVELS,
        "event count relative to v1 (300-800)",
        _intensity("volume_burst"),
    ),
    FamilySpec(
        "subtle_blend",
        "brute force blended towards an ordinary workstation",
        ("0.0", "0.25", "0.5", "0.75"),
        "blend factor (0 = attack, 1 = benign)",
        _subtle,
    ),
    FamilySpec(
        "low_and_slow_multiwindow",
        "guessing spread over every window of a day",
        ("2", "5", "10", "20"),
        "events per 15-minute window (96 windows)",
        _slow_multiwindow,
        note="Each window is judged alone by a per-window model; windows under the "
        "minimum event count are never scored.",
    ),
    FamilySpec(
        "compromised_host",
        "attack inside a host's normal traffic",
        ("5%", "20%", "50%", "100%"),
        "attack share of the window's events",
        _compromised,
    ),
    FamilySpec(
        "mixed_campaign",
        "spray window followed by a guessing-burst window",
        ("0.5x", "1x", "2x"),
        "event count relative to v1",
        _campaign,
    ),
    FamilySpec(
        "nat_dilution",
        "spray from a NAT egress with legitimate traffic around it",
        ("1:1", "1:10", "1:50"),
        "legitimate events per attack event",
        _nat_dilution,
        gap=True,
        note="Per-IP windows blend attack and legitimate events.",
    ),
    FamilySpec(
        "distributed",
        "one account hit from many IPs, a few attempts each",
        ("10", "30", "100"),
        "number of source IPs",
        _distributed,
        gap=True,
        note="Grouping by source IP splits the attack into tiny, benign-looking windows.",
    ),
    FamilySpec(
        "shared_account_low_rate",
        "a shared account failing a little on 12 hosts",
        ("1", "3", "6"),
        "extra failures per host per window",
        _shared_account,
        gap=True,
        note="The shared account is invisible: the model has no per-account view.",
    ),
)
FAMILIES_BY_NAME: dict[str, FamilySpec] = {f.name: f for f in FAMILIES}
_FAMILY_INDEX: dict[str, int] = {f.name: i for i, f in enumerate(FAMILIES)}


def _rank(label: WindowLabel) -> tuple[int, str]:
    return _FAMILY_INDEX[label.category], label.attack_id or ""


def _level_index(family: str, level: str) -> int:
    return FAMILIES_BY_NAME[family].levels.index(level)


@dataclass(frozen=True, slots=True)
class AttackPlan:
    """``count`` attacks of one family at one parameter level."""

    family: str
    level: str
    count: int = 1

    def __post_init__(self) -> None:
        spec = FAMILIES_BY_NAME.get(self.family)
        if spec is None:
            msg = f"unknown attack family: {self.family}"
            raise ValueError(msg)
        if self.level not in spec.levels:
            msg = f"{self.family} has no level {self.level!r} (choose from {spec.levels})"
            raise ValueError(msg)
        if not 1 <= self.count <= MAX_PER_CELL:
            msg = f"count must be between 1 and {MAX_PER_CELL}"
            raise ValueError(msg)


def plan_for(per_cell: int = 1, families: Sequence[str] | None = None) -> tuple[AttackPlan, ...]:
    """Every (family, level) cell with ``per_cell`` attacks each."""
    chosen = [f for f in FAMILIES if families is None or f.name in families]
    return tuple(AttackPlan(f.name, lv, per_cell) for f in chosen for lv in f.levels)


def catalogue() -> list[dict[str, object]]:
    """A serialisable description of every family, for reports."""
    return [
        {
            "family": f.name,
            "description": f.description,
            "levels": list(f.levels),
            "level_meaning": f.parameter,
            "structural_gap": f.gap,
            "note": f.note,
        }
        for f in FAMILIES
    ]


# --- benign generation ---------------------------------------------------------------------------


def _typical_hosts(n: int, prefix: str) -> list[tuple[str, Profile]]:
    return [(f"{prefix}.{i + 1}", BENIGN_PROFILES[i % len(BENIGN_PROFILES)]) for i in range(n)]


SHIFT_POPULATION = ("kiosk", "build_server", "nat_gateway")


def _benign_typical(b: _Build, hosts: list[tuple[str, Profile]]) -> None:
    unseen = 0
    if b.shift is not None:
        unseen = math.ceil(b.shift.new_population_fraction * len(hosts) - 1e-9)
    for i, (ip, profile) in enumerate(hosts):
        if i < unseen:  # a host type the model never saw in training
            profile = HARD_PROFILES[SHIFT_POPULATION[i % len(SHIFT_POPULATION)]]
        rng, sink = b.rng("benign", ip), b.sink(f"b:{ip}")
        for w in range(b.windows):
            days = (b.w_start(w) - b.start).total_seconds() / 86_400
            mix = _profile_mix(rng, profile, b.w_start(w), shift=b.shift, elapsed_days=days)
            _emit(rng, sink, ip, b.w_start(w), b.window, mix)
        for e in sink.events:
            b.benign_counts[(ip, b.index_of(e.timestamp))] += 1


def _incident(b: _Build, incident: Incident) -> None:
    """Apply a benign fleet-wide incident to a fixed share of the typical hosts."""
    rng = b.rng("incident", incident.kind)
    k = max(1, math.ceil(incident.fraction * len(b.typical) - 1e-9))
    chosen = rng.sample([ip for ip, _ in b.typical], k=k)
    profiles = dict(b.typical)
    category = f"fleet_{incident.kind}"
    for ip in sorted(chosen):
        sink = b.sink(f"i:{ip}")
        for w in range(incident.window, min(b.windows, incident.window + incident.length)):
            if incident.kind == "credential_outage":
                mix = Mix(rng.randint(40, 80), 0.9, 0.0, 1, ("idp",), 2, Severity.INFO, 0.4)
            else:
                base = profiles[ip]
                count = round(base.mean_events * _diurnal(b.w_start(w)) * rng.uniform(3.0, 6.0))
                mix = Mix(count, 0.01, 0.0, 1, ("idp", "webapp"), rng.randint(8, 15))
            _emit(rng, sink, ip, b.w_start(w), b.window, mix)
            b.labels[(f"ip:{ip}", b.w_start(w))] = WindowLabel("benign", category)


def _hard_label(category: str) -> WindowLabel:
    return WindowLabel("benign", category)


def _benign_hard(b: _Build, prefix: str, per_category: int) -> list[str]:
    ips: list[str] = []
    n = HARD_HOST_OFFSET
    for category in HARD_CATEGORIES:
        for k in range(per_category):
            n += 1
            ip = f"{prefix}.{n}"
            ips.append(ip)
            rng, sink = b.rng("hard", category, ip), b.sink(f"h:{category}:{ip}")
            entity = f"ip:{ip}"
            if category in (NEW_POPULATION, NAT_GATEWAY):
                name = NAT_GATEWAY if category == NAT_GATEWAY else ("kiosk", "build_server")[k % 2]
                profile = HARD_PROFILES[name]
                for w in range(b.windows):
                    _emit(
                        rng,
                        sink,
                        ip,
                        b.w_start(w),
                        b.window,
                        _profile_mix(rng, profile, b.w_start(w)),
                    )
                    b.labels[(entity, b.w_start(w))] = _hard_label(category)
                continue
            ep = EPISODES[category]
            base = BENIGN_PROFILES[ep.base]
            episode_windows = set(
                rng.sample(range(b.windows), k=min(b.windows, rng.randint(*ep.windows)))
            )
            for w in range(b.windows):
                _emit(rng, sink, ip, b.w_start(w), b.window, _profile_mix(rng, base, b.w_start(w)))
                if w not in episode_windows:
                    continue
                count = (
                    rng.randint(*ep.count)
                    if ep.count
                    else round(
                        base.mean_events
                        * _diurnal(b.w_start(w))
                        * rng.uniform(*(ep.mult or (1, 1)))
                    )
                )
                mix = Mix(
                    count,
                    ep.fail_rate,
                    ep.deny_rate,
                    ep.users,
                    ep.apps,
                    rng.randint(*ep.destinations),
                    Severity.INFO,
                    ep.spread,
                )
                _emit(rng, sink, ip, b.w_start(w), b.window, mix)
                b.labels[(entity, b.w_start(w))] = _hard_label(category)
    return ips


# --- public generator ---------------------------------------------------------------------


def generate_v2(
    *,
    seed: int,
    role: str,
    start: datetime,
    windows: int,
    window: timedelta,
    benign_entities: int,
    ip_prefix: str,
    plan: Sequence[AttackPlan] = (),
    hard_benign_per_category: int = 0,
    severity_mode: SeverityMode = "benign_like",
    shift: Shift | None = None,
    incident: Incident | None = None,
    attack_window: int | None = None,
) -> SyntheticSetV2:
    """Typical benign hosts, optional hard benign hosts, and the planned attacks.

    ``role`` names the random streams ("train" or "eval"), so the two periods never share draws.
    ``shift`` changes ordinary behaviour, ``incident`` adds a benign fleet-wide event, and
    ``attack_window`` forces every attack to start in one window (so attacks and an incident can
    be made to coincide). All three default to "off" and then change nothing.
    """
    if int(start.timestamp()) % int(window.total_seconds()) != 0:
        msg = "start must be aligned to the window size"
        raise ValueError(msg)
    if windows < 2:
        msg = "windows must be at least 2"
        raise ValueError(msg)
    if not 1 <= benign_entities <= MAX_BENIGN_HOSTS:
        msg = f"benign_entities must be between 1 and {MAX_BENIGN_HOSTS}"
        raise ValueError(msg)
    if not 0 <= hard_benign_per_category <= MAX_HARD_PER_CATEGORY:
        msg = f"hard_benign_per_category must be between 0 and {MAX_HARD_PER_CATEGORY}"
        raise ValueError(msg)
    if severity_mode not in ("benign_like", "as_v1"):
        msg = "severity_mode must be 'benign_like' or 'as_v1'"
        raise ValueError(msg)
    if incident is not None and incident.window >= windows:
        msg = "the incident window is outside the generated period"
        raise ValueError(msg)
    if attack_window is not None and not 0 <= attack_window < windows:
        msg = "attack_window is outside the generated period"
        raise ValueError(msg)
    b = _Build(seed, role, start, windows, window, severity_mode, shift, attack_window)
    b.typical = _typical_hosts(benign_entities, ip_prefix)
    _benign_typical(b, b.typical)
    hard_ips = (
        _benign_hard(b, ip_prefix, hard_benign_per_category) if hard_benign_per_category else []
    )
    if incident is not None:
        _incident(b, incident)

    attacks: dict[str, AttackRecord] = {}
    for item in plan:
        spec = FAMILIES_BY_NAME[item.family]
        for i in range(item.count):
            aid = f"{item.family}:{item.level}:{i}"
            rng = b.rng("attack", aid)
            attacks[aid] = spec.build(b, rng, aid, item.level, _FAMILY_INDEX[item.family], i)

    events = [
        e
        for s in b.sinks
        for e in s.events
        if not (s.component.startswith("b:") and (e.source_ip, b.index_of(e.timestamp)) in b.drop)
    ]
    events.sort(key=lambda e: (e.timestamp, e.id))
    benign = frozenset({f"ip:{ip}" for ip, _ in b.typical} | {f"ip:{ip}" for ip in hard_ips})
    attackers = frozenset(e for a in attacks.values() for e in a.entities) - benign
    return SyntheticSetV2(
        events=events,
        labels=b.labels,
        attacks=attacks,
        benign_entities=benign,
        attacker_entities=attackers,
        start=start,
        window=window,
        windows=windows,
        severity_mode=severity_mode,
        hard_benign_per_category=hard_benign_per_category,
        meta={
            "data_kind": DATA_KIND,
            "role": role,
            "seed": str(seed),
            "label_overlaps": str(b.overlaps),
        },
    )


# --- train / evaluation split -------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SplitSetup:
    window_seconds: int = 900
    train_windows: int = 96  # one day of 15-minute windows
    train_entities: int = 20
    eval_windows: int = 96
    eval_entities: int = 20
    hard_benign_per_category: int = 0  # 0 = typical benign only (arm B); > 0 adds hard benign (C)
    attacks_per_cell: int = 1
    families: tuple[str, ...] | None = None
    severity_mode: SeverityMode = "benign_like"


@dataclass(frozen=True, slots=True)
class Split:
    train: SyntheticSetV2
    evaluation: SyntheticSetV2


def make_split(seed: int, setup: SplitSetup | None = None) -> Split:
    """Training on typical benign traffic; evaluation later, on disjoint entities."""
    setup = setup or SplitSetup()
    window = timedelta(seconds=setup.window_seconds)
    train = generate_v2(
        seed=seed,
        role="train",
        start=EPOCH,
        windows=setup.train_windows,
        window=window,
        benign_entities=setup.train_entities,
        ip_prefix="10.1.0",
    )
    eval_start = EPOCH + setup.train_windows * window
    evaluation = generate_v2(
        seed=seed,
        role="eval",
        start=eval_start,
        windows=setup.eval_windows,
        window=window,
        benign_entities=setup.eval_entities,
        ip_prefix="10.2.0",
        plan=plan_for(setup.attacks_per_cell, setup.families),
        hard_benign_per_category=setup.hard_benign_per_category,
        severity_mode=setup.severity_mode,
    )
    assert_no_leakage(train, evaluation)
    return Split(train, evaluation)


def assert_no_leakage(train: SyntheticSetV2, evaluation: SyntheticSetV2) -> None:
    """Disjoint entities, evaluation strictly after training, no attack in the training set."""
    shared = train.entities & evaluation.entities
    if shared:
        msg = f"training and evaluation entities overlap: {sorted(shared)[:3]}"
        raise AssertionError(msg)
    if train.attacks:
        msg = "the training set must not contain attacks"
        raise AssertionError(msg)
    if train.events[-1].timestamp >= evaluation.events[0].timestamp:
        msg = "evaluation period overlaps the training period"
        raise AssertionError(msg)
