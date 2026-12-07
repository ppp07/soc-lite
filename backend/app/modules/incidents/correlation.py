"""Alert correlation: a pure, deterministic planner (ADR-0018). No I/O, no clock, no randomness.

Two alerts are *related* only when **both** hold:

1. they share an entity (a source IP, or an account name that is not a generic one such as
   ``root``), and
2. their time ranges are at most ``window`` apart.

Time proximity alone never groups anything, and neither does a shared generic account name:
``root`` is attacked from everywhere, so sharing it says nothing about a common actor.

Alerts split into *core* (severity at or above the minimum, not a weak rule) and *supporting*.
Only core alerts start an incident and count toward the threshold; supporting alerts join an
incident that already has related core evidence. Every placement records why (the signals shared
and the alert or incident it matched), so an analyst can audit or override it.

Output depends only on the inputs: alerts are processed in (first_seen, id) order and every tie
is broken by id or reference.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import ip_address

from app.modules.events.schemas import Severity
from app.modules.incidents.schemas import IncidentStatus

# Rules whose alerts are too weak or generic to start or bridge an incident on their own.
WEAK_RULES = frozenset({"events.high_volume", "ml.anomaly", "auth.repeated_failed_login"})
# Account names that attackers try everywhere: sharing one is not a correlation signal.
GENERIC_ACCOUNTS = frozenset(
    {
        "root", "admin", "administrator", "user", "test", "guest", "ubuntu", "oracle",
        "postgres", "mysql", "ftp", "pi", "support", "info", "git",
    }
)  # fmt: skip
MAX_COMPONENT = 500  # one incident holds at most this many alerts (matches the link cap)


@dataclass(frozen=True, slots=True)
class CorrelationConfig:
    window: timedelta = timedelta(hours=1)
    min_severity: Severity = Severity.MEDIUM
    solo_min_severity: Severity = Severity.HIGH
    min_alerts: int = 2
    reopen_window: timedelta = timedelta(hours=24)
    generic_accounts: frozenset[str] = GENERIC_ACCOUNTS
    weak_rules: frozenset[str] = WEAK_RULES


@dataclass(frozen=True, slots=True)
class AlertFacts:
    id: str
    rule_key: str
    rule_name: str
    severity: Severity
    first_seen: datetime
    last_seen: datetime
    ips: frozenset[str]
    users: frozenset[str]


@dataclass(frozen=True, slots=True)
class IncidentFacts:
    id: str
    reference: str
    status: IncidentStatus
    auto: bool  # only auto-created incidents accept automatic attachment
    ips: frozenset[str]
    users: frozenset[str]
    first_alert_at: datetime
    last_alert_at: datetime
    resolved_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class Reason:
    """Why one alert is in an incident. ``signals`` are ``(type, value)`` pairs."""

    signals: tuple[tuple[str, str], ...]
    matched: str | None  # alert id, or incident reference when attaching; None = the seed alert
    gap_seconds: int
    role: str  # "seed" | "related" | "supporting" | "attached"


@dataclass(slots=True)
class NewGroup:
    alerts: list[AlertFacts]
    reasons: dict[str, Reason]
    related_reference: str | None = None  # a resolved/closed incident this one follows


@dataclass(slots=True)
class Attachment:
    incident: IncidentFacts
    alerts: list[AlertFacts] = field(default_factory=list)
    reasons: dict[str, Reason] = field(default_factory=dict)
    reopen: bool = False


@dataclass(slots=True)
class Plan:
    new_groups: list[NewGroup] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    unmatched: int = 0  # alerts left alone (below thresholds); reconsidered on later runs


def _usable_ip(value: str) -> bool:
    try:
        ip = ip_address(value)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast)


def shared_signals(
    ips_a: frozenset[str],
    users_a: frozenset[str],
    ips_b: frozenset[str],
    users_b: frozenset[str],
    generic: frozenset[str],
) -> tuple[tuple[str, str], ...]:
    out = [("source_ip", ip) for ip in sorted(ips_a & ips_b) if _usable_ip(ip)]
    out += [("account", u) for u in sorted(users_a & users_b) if u.lower() not in generic]
    return tuple(out)


def gap_seconds(a_first: datetime, a_last: datetime, b_first: datetime, b_last: datetime) -> int:
    """Seconds between two time ranges; 0 when they overlap."""
    return max(0, int((max(a_first, b_first) - min(a_last, b_last)).total_seconds()))


def is_core(alert: AlertFacts, config: CorrelationConfig) -> bool:
    return (
        alert.severity.rank >= config.min_severity.rank and alert.rule_key not in config.weak_rules
    )


def _related(a: AlertFacts, b: AlertFacts, config: CorrelationConfig) -> Reason | None:
    signals = shared_signals(a.ips, a.users, b.ips, b.users, config.generic_accounts)
    if not signals:
        return None
    gap = gap_seconds(a.first_seen, a.last_seen, b.first_seen, b.last_seen)
    if gap > config.window.total_seconds():
        return None
    return Reason(signals=signals, matched=a.id, gap_seconds=gap, role="related")


def _incident_match(
    alert: AlertFacts, incident: IncidentFacts, config: CorrelationConfig
) -> Reason | None:
    signals = shared_signals(
        alert.ips, alert.users, incident.ips, incident.users, config.generic_accounts
    )
    if not signals:
        return None
    gap = gap_seconds(
        alert.first_seen, alert.last_seen, incident.first_alert_at, incident.last_alert_at
    )
    if gap > config.window.total_seconds():
        return None
    return Reason(signals=signals, matched=incident.reference, gap_seconds=gap, role="attached")


def _attachable(
    incident: IncidentFacts, alert: AlertFacts, core: bool, now: datetime, config: CorrelationConfig
) -> bool | None:
    """True = attach, None = attach and reopen, False = not eligible."""
    if not incident.auto or incident.status is IncidentStatus.CLOSED:
        return False
    if incident.status is not IncidentStatus.RESOLVED:
        return True
    # Only a qualifying alert, soon after resolution, reopens: a weak alert must not undo a
    # resolution, and a long-quiet resolved incident stays resolved (a new one is made instead).
    if (
        core
        and incident.resolved_at is not None
        and config.reopen_window > timedelta(0)
        and now - incident.resolved_at <= config.reopen_window
    ):
        return None
    return False


def plan_correlation(
    alerts: list[AlertFacts],
    incidents: list[IncidentFacts],
    now: datetime,
    config: CorrelationConfig,
) -> Plan:
    plan = Plan()
    ordered = sorted(alerts, key=lambda a: (a.first_seen, a.id))
    candidates = sorted(incidents, key=lambda i: (i.last_alert_at, i.reference), reverse=True)
    attachments: dict[str, Attachment] = {}
    remaining: list[AlertFacts] = []

    # 1. Alerts that continue an existing automatic incident join it (newest incident first).
    for alert in ordered:
        core = is_core(alert, config)
        placed = False
        for incident in candidates:
            verdict = _attachable(incident, alert, core, now, config)
            if verdict is False:
                continue
            reason = _incident_match(alert, incident, config)
            if reason is None:
                continue
            att = attachments.setdefault(incident.id, Attachment(incident))
            att.alerts.append(alert)
            att.reasons[alert.id] = reason
            att.reopen = att.reopen or verdict is None
            placed = True
            break
        if not placed:
            remaining.append(alert)
    plan.attachments = sorted(attachments.values(), key=lambda a: a.incident.reference)

    # 2. The rest: connected components over "related" among core alerts.
    core_alerts = [a for a in remaining if is_core(a, config)]
    parent = {a.id: a.id for a in core_alerts}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    by_signal: dict[tuple[str, str], list[AlertFacts]] = defaultdict(list)
    for alert in core_alerts:
        for ip in alert.ips:
            by_signal[("source_ip", ip)].append(alert)
        for user in alert.users:
            by_signal[("account", user)].append(alert)
    edges: dict[str, list[tuple[AlertFacts, Reason]]] = defaultdict(list)
    seen_pairs: set[tuple[str, str]] = set()
    for members in by_signal.values():
        for i, a in enumerate(members):
            for b in members[i + 1 :]:
                pair = (a.id, b.id) if a.id < b.id else (b.id, a.id)
                if pair in seen_pairs:
                    continue  # already evaluated through another shared signal
                seen_pairs.add(pair)
                reason = _related(a, b, config)  # all shared signals at once
                if reason is None:
                    continue
                edges[a.id].append((b, reason))
                edges[b.id].append((a, Reason(reason.signals, b.id, reason.gap_seconds, "related")))
                parent[find(a.id)] = find(b.id)

    components: dict[str, list[AlertFacts]] = defaultdict(list)
    for alert in core_alerts:
        components[find(alert.id)].append(alert)

    supporting = [a for a in remaining if not is_core(a, config)]
    grouped: set[str] = set()
    for members in sorted(components.values(), key=lambda m: (m[0].first_seen, m[0].id)):
        members.sort(key=lambda a: (a.first_seen, a.id))
        qualifies = len(members) >= config.min_alerts or any(
            m.severity.rank >= config.solo_min_severity.rank for m in members
        )
        if not qualifies:
            continue
        members = members[:MAX_COMPONENT]
        ids = {m.id for m in members}
        # Breadth-first from the earliest alert, so each reason names the alert that pulled it in.
        reasons: dict[str, Reason] = {members[0].id: Reason((), None, 0, "seed")}
        queue = [members[0]]
        while queue:
            current = queue.pop(0)
            for other, reason in sorted(
                edges[current.id], key=lambda e: (e[0].first_seen, e[0].id)
            ):
                if other.id in ids and other.id not in reasons:
                    reasons[other.id] = Reason(
                        reason.signals, current.id, reason.gap_seconds, "related"
                    )
                    queue.append(other)
        chosen = [m for m in members if m.id in reasons]
        for alert in supporting:
            if alert.id in grouped or len(chosen) >= MAX_COMPONENT:
                continue
            for member in chosen:
                if member.id not in ids:
                    continue
                reason = _related(member, alert, config)
                if reason is not None:
                    reasons[alert.id] = Reason(
                        reason.signals, member.id, reason.gap_seconds, "supporting"
                    )
                    chosen.append(alert)
                    grouped.add(alert.id)
                    break
        chosen.sort(key=lambda a: (a.first_seen, a.id))
        plan.new_groups.append(NewGroup(alerts=chosen, reasons=reasons))
        grouped.update(a.id for a in chosen)

    # 3. A new group that continues a resolved/closed incident says so (never merges into it).
    for group in plan.new_groups:
        ips = frozenset().union(*(a.ips for a in group.alerts))
        users = frozenset().union(*(a.users for a in group.alerts))
        first = min(a.first_seen for a in group.alerts)
        last = max(a.last_seen for a in group.alerts)
        for incident in candidates:
            if incident.status not in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED):
                continue
            if shared_signals(
                ips, users, incident.ips, incident.users, config.generic_accounts
            ) and (
                gap_seconds(first, last, incident.first_alert_at, incident.last_alert_at)
                <= config.window.total_seconds()
            ):
                group.related_reference = incident.reference
                break
    plan.unmatched = len(ordered) - len(grouped) - sum(len(a.alerts) for a in plan.attachments)
    return plan
