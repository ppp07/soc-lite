"""Long-horizon authentication rules: low-and-slow brute force, spraying, distributed attempts.

The original rules look at one IP (or one account) inside a window of at most a few minutes to
an hour. These three look at a horizon of 24 hours (configurable up to 7 days) and add the two
dimensions those rules cannot see: many accounts per IP and many IPs per account.

Design constraints (see docs/adr/0013):
- Pure and event-time: windows use ``event.timestamp``; ``now`` only anchors the horizon.
- Compact: one pass keeps small per-entity aggregates (counters, a bitmask of active hours, a
  running burst maximum, capped sets), never per-event objects. A second pass collects
  evidence ids for the few entities that qualify.
- Bounded and honest: entity maps and per-entity sets have hard caps. Exceeding the entity cap
  raises ``RuleSkipped`` (no alerts from partial data); per-entity set overflow is reported in
  ``details`` as a lower bound.
- Advisory only: a detection is an alert. A success from the same sources is supporting context
  in the alert text and details; it never changes severity and is not proof of compromise.

Known approximation: the burst guard uses fixed 5-minute buckets, so a burst straddling a bucket
boundary is split and its share can be underestimated by up to half. The consequence is a
slow-rule alert alongside the burst rules' alert for the same IP, not a missed detection.

Every rule ignores events without ``metadata.username`` where it needs one (spraying and
distributed attempts), and says so in its description.
"""

from collections import defaultdict
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta

from pydantic import Field

from app.modules.detection.normalization import NormalizedEvent
from app.modules.detection.rules.base import (
    MAX_EVIDENCE,
    Detection,
    HorizonSeconds,
    Rule,
    RuleParams,
    RuleSkipped,
    ScanProfile,
    distinct_sorted,
)
from app.modules.detection.severity import SeverityPolicy, policy
from app.modules.events.schemas import Category, Severity

MAX_ENTITIES = 50_000  # distinct IPs (or accounts) aggregated per evaluation
MAX_SET = 1_000  # distinct accounts per IP / IPs per account tracked exactly
BURST_BUCKET_SECONDS = 300
SUPPORT_IDS = 5  # success events kept as supporting evidence
ENTITY_CAP_REASON = "entity_cap_exceeded"


class _HorizonParams(RuleParams):
    horizon_seconds: HorizonSeconds = 86_400
    # Share of the entity's authentication events that failed. Busy shared gateways (NAT, VPN,
    # proxies) fail a few percent of the time; a guessing source fails most of the time.
    min_failure_share: float = Field(default=0.2, ge=0.0, le=1.0)
    severity: SeverityPolicy


def _window(
    events: Sequence[NormalizedEvent], now: datetime, horizon: int
) -> list[NormalizedEvent]:
    start = now - timedelta(seconds=horizon)
    return [
        e
        for e in events
        if start <= e.timestamp <= now and (e.is_failed_auth or e.is_successful_auth)
    ]


def _ids(
    fails: list[str], successes: list[str]
) -> tuple[str, ...]:  # failures first, then a few supporting successes, all capped
    return (*fails[: MAX_EVIDENCE - SUPPORT_IDS], *successes[:SUPPORT_IDS])[:MAX_EVIDENCE]


def _share(part: int, whole: int) -> float:
    return part / whole if whole else 0.0


class _IpAgg:
    __slots__ = (
        "auth", "bucket", "bucket_n", "burst_max", "failures", "first", "hours", "last",
        "named_failures", "overflow", "users",
    )  # fmt: skip

    def __init__(self) -> None:
        self.auth = 0  # failed + successful authentications
        self.failures = 0
        self.named_failures = 0  # failures that carry an account name
        self.hours = 0  # bitmask of hours (since horizon start) with a failure
        self.bucket = -1
        self.bucket_n = 0
        self.burst_max = 0  # most failures in one 5-minute bucket
        self.users: set[str] = set()
        self.overflow = False  # more than MAX_SET accounts: ``users`` is a lower bound
        self.first: datetime | None = None
        self.last: datetime | None = None


def _aggregate_by_ip(events: Sequence[NormalizedEvent], start: datetime) -> dict[str, _IpAgg]:
    aggs: dict[str, _IpAgg] = {}
    for e in events:  # sorted ascending: bucket counters can be running values
        agg = aggs.get(e.source_ip)
        if agg is None:
            if len(aggs) >= MAX_ENTITIES:
                raise RuleSkipped(ENTITY_CAP_REASON)
            agg = aggs[e.source_ip] = _IpAgg()
        agg.auth += 1
        if not e.is_failed_auth:
            continue
        agg.failures += 1
        seconds = (e.timestamp - start).total_seconds()
        agg.hours |= 1 << int(seconds // 3600)
        bucket = int(seconds // BURST_BUCKET_SECONDS)
        if bucket == agg.bucket:
            agg.bucket_n += 1
        else:
            agg.bucket, agg.bucket_n = bucket, 1
        agg.burst_max = max(agg.burst_max, agg.bucket_n)
        if e.username is not None:
            agg.named_failures += 1
            if e.username in agg.users:
                pass
            elif len(agg.users) < MAX_SET:
                agg.users.add(e.username)
            else:
                agg.overflow = True
        agg.first = agg.first or e.timestamp
        agg.last = e.timestamp
    return aggs


def _collect_ip_evidence(
    events: Sequence[NormalizedEvent],
    ips: set[str],
    related_success: Callable[[str, NormalizedEvent], bool],
) -> dict[str, tuple[list[str], list[str], int]]:
    """Per qualifying IP: failure ids, supporting success ids and the number of such successes."""
    out: dict[str, tuple[list[str], list[str], int]] = {ip: ([], [], 0) for ip in ips}
    for e in events:
        if e.source_ip not in ips:
            continue
        fails, successes, n = out[e.source_ip]
        if e.is_failed_auth:
            if len(fails) < MAX_EVIDENCE:
                fails.append(e.id)
        elif related_success(e.source_ip, e):
            if len(successes) < SUPPORT_IDS:
                successes.append(e.id)
            out[e.source_ip] = (fails, successes, n + 1)
    return out


def _fmt(value: float) -> str:
    return f"{value:.2f}"


class SlowBruteForceParams(_HorizonParams):
    min_active_hours: int = Field(default=6, ge=2, le=168)
    # Most of the failures in one 5-minute bucket = a burst, which the burst rules already cover.
    max_burst_share: float = Field(default=0.5, gt=0.0, le=1.0)


class SlowBruteForce(Rule[SlowBruteForceParams]):
    key = "auth.slow_brute_force"
    name = "Low-and-slow brute force"
    description = (
        "Sustained failed authentications from one source IP spread across many hours of the "
        "horizon (24h by default): too slow for the burst rules, but persistent. Skipped for "
        "IPs whose failures are a small share of their authentications (busy gateways) and for "
        "IPs whose failures are mostly one burst. Experimental thresholds; ships disabled."
    )
    params_model = SlowBruteForceParams
    categories = frozenset({Category.AUTHENTICATION})
    scan_profile = ScanProfile.AUTH_HORIZON
    enabled_by_default = False

    def default_params(self) -> SlowBruteForceParams:
        return SlowBruteForceParams(
            severity=policy((30, Severity.MEDIUM), (100, Severity.HIGH)),
        )

    def lookback(self, params: SlowBruteForceParams) -> timedelta:
        return timedelta(seconds=params.horizon_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: SlowBruteForceParams, now: datetime
    ) -> list[Detection]:
        window = _window(events, now, params.horizon_seconds)
        start = now - timedelta(seconds=params.horizon_seconds)
        threshold = params.severity.tiers[0].min_count
        qualified: dict[str, _IpAgg] = {}
        for ip, a in _aggregate_by_ip(window, start).items():
            if (
                a.failures >= threshold
                and a.hours.bit_count() >= params.min_active_hours
                and _share(a.burst_max, a.failures) <= params.max_burst_share
                and _share(a.failures, a.auth) >= params.min_failure_share
            ):
                qualified[ip] = a
        if not qualified:
            return []
        evidence = _collect_ip_evidence(window, set(qualified), lambda _ip, _e: True)
        horizon = timedelta(seconds=params.horizon_seconds)
        out: list[Detection] = []
        for ip, a in sorted(qualified.items()):
            classified = params.severity.classify(a.failures, noun="failed authentications")
            if classified is None or a.first is None or a.last is None:  # pragma: no cover
                continue
            severity, reason = classified
            fails, succ, n_succ = evidence[ip]
            hours = a.hours.bit_count()
            out.append(
                Detection(
                    rule_key=self.key,
                    entity_key=f"ip:{ip}",
                    title=f"{a.failures} failed authentications from {ip} over {hours} hours",
                    description=(
                        f"{ip} failed authentication {a.failures} times across {hours} distinct "
                        f"hours between {a.first.isoformat()} and {a.last.isoformat()} "
                        f"({_fmt(_share(a.failures, a.auth) * 100)}% of its authentications); "
                        f"the busiest 5 minutes held {a.burst_max} of them. A slow, persistent "
                        "pattern. "
                        + (
                            f"The same IP also authenticated successfully {n_succ} time(s) in "
                            "the horizon (context only; not proof of compromise)."
                            if n_succ
                            else "No successful authentication from this IP in the horizon."
                        )
                    ),
                    severity=severity,
                    severity_reason=reason,
                    first_seen=a.first,
                    last_seen=a.last,
                    count=a.failures,
                    window=horizon,
                    ips=(ip,),
                    users=(),
                    evidence_event_ids=_ids(fails, succ),
                    details={
                        "failures": a.failures,
                        "active_hours": hours,
                        "busiest_5min_failures": a.burst_max,
                        "failure_share": _fmt(_share(a.failures, a.auth)),
                        "successes_from_ip": n_succ,
                        "horizon_seconds": params.horizon_seconds,
                    },
                )
            )
        return out


class PasswordSprayParams(_HorizonParams):
    min_failures: int = Field(default=15, ge=2, le=1_000_000)
    max_avg_failures_per_account: float = Field(default=3.0, ge=1.0, le=1_000.0)


class PasswordSpray(Rule[PasswordSprayParams]):
    key = "auth.password_spray"
    name = "Password spraying"
    description = (
        "One source IP failing authentication against many distinct accounts with only a few "
        "attempts each, over the horizon (24h by default). Needs metadata.username: events "
        "without an account name are ignored. Skipped for busy gateways (low failure share). "
        "Experimental thresholds; ships disabled."
    )
    params_model = PasswordSprayParams
    categories = frozenset({Category.AUTHENTICATION})
    scan_profile = ScanProfile.AUTH_HORIZON
    enabled_by_default = False

    def default_params(self) -> PasswordSprayParams:
        return PasswordSprayParams(
            severity=policy((10, Severity.MEDIUM), (25, Severity.HIGH), (60, Severity.CRITICAL)),
        )

    def lookback(self, params: PasswordSprayParams) -> timedelta:
        return timedelta(seconds=params.horizon_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: PasswordSprayParams, now: datetime
    ) -> list[Detection]:
        window = _window(events, now, params.horizon_seconds)
        start = now - timedelta(seconds=params.horizon_seconds)
        threshold = params.severity.tiers[0].min_count
        qualified: dict[str, _IpAgg] = {}
        for ip, a in _aggregate_by_ip(window, start).items():
            accounts = len(a.users)
            if (
                accounts >= threshold
                and a.named_failures >= params.min_failures
                # An overflowed account set is only a lower bound: a larger set only makes it
                # more spray-like, so the per-account average is not applied to it.
                and (
                    a.overflow or a.named_failures / accounts <= params.max_avg_failures_per_account
                )
                and _share(a.failures, a.auth) >= params.min_failure_share
            ):
                qualified[ip] = a
        if not qualified:
            return []
        targeted: dict[str, set[str]] = defaultdict(set)
        for e in window:
            if (
                e.source_ip in qualified
                and e.is_failed_auth
                and e.username is not None
                and len(targeted[e.source_ip]) < MAX_SET
            ):
                targeted[e.source_ip].add(e.username)
        evidence = _collect_ip_evidence(
            window,
            set(qualified),
            lambda ip, e: e.username is not None and e.username in targeted[ip],
        )
        horizon = timedelta(seconds=params.horizon_seconds)
        out: list[Detection] = []
        for ip, a in sorted(qualified.items()):
            accounts = len(a.users)
            classified = params.severity.classify(accounts, noun="distinct accounts")
            if classified is None or a.first is None or a.last is None:  # pragma: no cover
                continue
            severity, reason = classified
            fails, succ, n_succ = evidence[ip]
            avg = a.named_failures / accounts
            lower = "at least " if a.overflow else ""
            out.append(
                Detection(
                    rule_key=self.key,
                    entity_key=f"ip:{ip}",
                    title=f"{ip} failed authentication against {lower}{accounts} accounts",
                    description=(
                        f"{ip} failed authentication {a.named_failures} times against "
                        f"{lower}{accounts} distinct accounts (about {_fmt(avg)} attempts per "
                        f"account) between {a.first.isoformat()} and {a.last.isoformat()}: the "
                        "pattern of password spraying. "
                        + (
                            f"{n_succ} successful authentication(s) from this IP used an "
                            "account it had also failed against (context only; not proof of "
                            "compromise)."
                            if n_succ
                            else "No success from this IP on those accounts in the horizon."
                        )
                    ),
                    severity=severity,
                    severity_reason=reason,
                    first_seen=a.first,
                    last_seen=a.last,
                    count=a.named_failures,
                    window=horizon,
                    ips=(ip,),
                    users=distinct_sorted(list(a.users)),
                    evidence_event_ids=_ids(fails, succ),
                    details={
                        "distinct_accounts": accounts,
                        "accounts_capped": "yes" if a.overflow else "no",
                        "failures": a.named_failures,
                        "avg_failures_per_account": _fmt(avg),
                        "failure_share": _fmt(_share(a.failures, a.auth)),
                        "successes_on_targeted_accounts": n_succ,
                        "horizon_seconds": params.horizon_seconds,
                    },
                )
            )
        return out


class _UserAgg:
    __slots__ = ("auth", "failures", "first", "ips", "last", "overflow", "top")

    def __init__(self) -> None:
        self.auth = 0
        self.failures = 0
        self.ips: dict[str, int] = {}  # failing IP -> failures (capped at MAX_SET IPs)
        self.overflow = False
        self.top = 0
        self.first: datetime | None = None
        self.last: datetime | None = None


class DistributedBruteForceParams(_HorizonParams):
    min_failures: int = Field(default=20, ge=2, le=1_000_000)
    max_single_ip_share: float = Field(default=0.25, gt=0.0, le=1.0)


class DistributedBruteForce(Rule[DistributedBruteForceParams]):
    key = "auth.distributed_brute_force"
    name = "Distributed brute force"
    description = (
        "One account failing authentication from many distinct source IPs over the horizon "
        "(24h by default), with no single IP responsible for most of the failures. Needs "
        "metadata.username: events without an account name are ignored. Skipped for accounts "
        "whose failures are a small share of their authentications (e.g. shared service "
        "accounts). Experimental thresholds; ships disabled."
    )
    params_model = DistributedBruteForceParams
    categories = frozenset({Category.AUTHENTICATION})
    scan_profile = ScanProfile.AUTH_HORIZON
    enabled_by_default = False

    def default_params(self) -> DistributedBruteForceParams:
        return DistributedBruteForceParams(
            severity=policy((8, Severity.MEDIUM), (20, Severity.HIGH), (50, Severity.CRITICAL)),
        )

    def lookback(self, params: DistributedBruteForceParams) -> timedelta:
        return timedelta(seconds=params.horizon_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: DistributedBruteForceParams, now: datetime
    ) -> list[Detection]:
        window = [e for e in _window(events, now, params.horizon_seconds) if e.username is not None]
        threshold = params.severity.tiers[0].min_count
        aggs: dict[str, _UserAgg] = {}
        for e in window:
            assert e.username is not None  # noqa: S101 - filtered above
            agg = aggs.get(e.username)
            if agg is None:
                if len(aggs) >= MAX_ENTITIES:
                    raise RuleSkipped(ENTITY_CAP_REASON)
                agg = aggs[e.username] = _UserAgg()
            agg.auth += 1
            if not e.is_failed_auth:
                continue
            agg.failures += 1
            if e.source_ip in agg.ips:
                agg.ips[e.source_ip] += 1
            elif len(agg.ips) < MAX_SET:
                agg.ips[e.source_ip] = 1
            else:
                agg.overflow = True
            agg.top = max(agg.top, agg.ips.get(e.source_ip, 0))
            agg.first = agg.first or e.timestamp
            agg.last = e.timestamp
        qualified = {
            user: a
            for user, a in aggs.items()
            if len(a.ips) >= threshold
            and a.failures >= params.min_failures
            and _share(a.top, a.failures) <= params.max_single_ip_share
            and _share(a.failures, a.auth) >= params.min_failure_share
        }
        if not qualified:
            return []
        evidence: dict[str, tuple[list[str], list[str], int]] = {u: ([], [], 0) for u in qualified}
        for e in window:
            assert e.username is not None  # noqa: S101
            if e.username not in qualified:
                continue
            fails, successes, n = evidence[e.username]
            if e.is_failed_auth:
                if len(fails) < MAX_EVIDENCE:
                    fails.append(e.id)
            elif e.source_ip in qualified[e.username].ips:
                if len(successes) < SUPPORT_IDS:
                    successes.append(e.id)
                evidence[e.username] = (fails, successes, n + 1)
        horizon = timedelta(seconds=params.horizon_seconds)
        out: list[Detection] = []
        for user, a in sorted(qualified.items()):
            ips = len(a.ips)
            classified = params.severity.classify(ips, noun="distinct source IPs")
            if classified is None or a.first is None or a.last is None:  # pragma: no cover
                continue
            severity, reason = classified
            fails, succ, n_succ = evidence[user]
            lower = "at least " if a.overflow else ""
            out.append(
                Detection(
                    rule_key=self.key,
                    entity_key=f"user:{user}",
                    title=f"{user} failed authentication from {lower}{ips} source IPs",
                    description=(
                        f"Account {user} failed authentication {a.failures} times from "
                        f"{lower}{ips} distinct source IPs between {a.first.isoformat()} and "
                        f"{a.last.isoformat()}; no single IP made more than {a.top} of them. "
                        "The pattern of a distributed attempt on one account. "
                        + (
                            f"{n_succ} successful authentication(s) for this account came from "
                            "one of those IPs (context only; not proof of compromise)."
                            if n_succ
                            else "No success for this account from those IPs in the horizon."
                        )
                    ),
                    severity=severity,
                    severity_reason=reason,
                    first_seen=a.first,
                    last_seen=a.last,
                    count=a.failures,
                    window=horizon,
                    ips=distinct_sorted(list(a.ips)),
                    users=(user,),
                    evidence_event_ids=_ids(fails, succ),
                    details={
                        "distinct_source_ips": ips,
                        "ips_capped": "yes" if a.overflow else "no",
                        "failures": a.failures,
                        "max_failures_from_one_ip": a.top,
                        "failure_share": _fmt(_share(a.failures, a.auth)),
                        "successes_from_failing_ips": n_succ,
                        "horizon_seconds": params.horizon_seconds,
                    },
                )
            )
        return out
