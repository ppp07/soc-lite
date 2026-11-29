"""Source-IP rules for successful logins. Both need ``metadata.username``: events without an
account name are ignored, because without one there is no baseline to compare against."""

from collections import Counter, defaultdict
from collections.abc import Sequence
from datetime import datetime, timedelta

from pydantic import Field

from app.modules.detection.normalization import NormalizedEvent
from app.modules.detection.rules.base import (
    Detection,
    Rule,
    RuleParams,
    WindowSeconds,
    cap_ids,
    distinct_sorted,
)
from app.modules.detection.severity import SeverityPolicy, policy
from app.modules.events.schemas import Category, Severity


def _logins_by_user(events: Sequence[NormalizedEvent]) -> dict[str, list[NormalizedEvent]]:
    grouped: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for e in events:  # input is already sorted, so each list stays sorted
        if e.is_successful_auth and e.username is not None:
            grouped[e.username].append(e)
    return grouped


class MultipleSourceIpsParams(RuleParams):
    window_seconds: WindowSeconds = 3600
    # Tiers are keyed on the number of distinct source IPs.
    severity: SeverityPolicy


class MultipleSourceIps(Rule[MultipleSourceIpsParams]):
    key = "auth.multiple_source_ips"
    name = "Logins from multiple source IPs"
    description = (
        "One account authenticated successfully from several distinct source IPs within a "
        "window. Can be benign (VPN, mobile network, NAT pools): tune the thresholds."
    )
    params_model = MultipleSourceIpsParams
    categories = frozenset({Category.AUTHENTICATION})

    def default_params(self) -> MultipleSourceIpsParams:
        return MultipleSourceIpsParams(
            window_seconds=3600,
            severity=policy((3, Severity.MEDIUM), (6, Severity.HIGH)),
        )

    def lookback(self, params: MultipleSourceIpsParams) -> timedelta:
        return timedelta(seconds=params.window_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: MultipleSourceIpsParams, now: datetime
    ) -> list[Detection]:
        _ = now
        window = timedelta(seconds=params.window_seconds)
        threshold = params.severity.tiers[0].min_count
        out: list[Detection] = []
        for user, logins in sorted(_logins_by_user(events).items()):
            counts: Counter[str] = Counter()
            left = 0
            episode: tuple[int, int, int] | None = None  # (start, stop_inclusive, max_distinct)
            episodes: list[tuple[int, int, int]] = []
            for right, event in enumerate(logins):
                counts[event.source_ip] += 1
                while event.timestamp - logins[left].timestamp > window:
                    ip = logins[left].source_ip
                    counts[ip] -= 1
                    if counts[ip] == 0:
                        del counts[ip]
                    left += 1
                distinct = len(counts)
                if distinct >= threshold:
                    episode = (
                        (left, right, distinct)
                        if episode is None
                        else (episode[0], right, max(episode[2], distinct))
                    )
                elif episode is not None:
                    episodes.append(episode)
                    episode = None
            if episode is not None:
                episodes.append(episode)
            for start, stop, distinct in episodes:
                hits = logins[start : stop + 1]
                ips = distinct_sorted([e.source_ip for e in hits])
                classified = params.severity.classify(distinct, noun="distinct source IPs")
                if classified is None:  # pragma: no cover
                    continue
                severity, reason = classified
                out.append(
                    Detection(
                        rule_key=self.key,
                        entity_key=f"user:{user}",
                        title=f"{user} logged in from {distinct} source IPs",
                        description=(
                            f"Account {user} authenticated from {distinct} distinct source IPs "
                            f"within {params.window_seconds}s "
                            f"({hits[0].timestamp.isoformat()} to "
                            f"{hits[-1].timestamp.isoformat()})."
                        ),
                        severity=severity,
                        severity_reason=reason,
                        first_seen=hits[0].timestamp,
                        last_seen=hits[-1].timestamp,
                        count=len(hits),
                        window=window,
                        ips=ips,
                        users=(user,),
                        evidence_event_ids=cap_ids(hits),
                        details={"distinct_source_ips": distinct},
                    )
                )
        return out


class UnusualSourceIpParams(RuleParams):
    window_seconds: WindowSeconds = 3600  # how recent a first-seen login must be to alert
    baseline_days: int = Field(default=7, ge=1, le=90)
    min_baseline_logins: int = Field(default=5, ge=1, le=10_000)
    severity: Severity = Severity.LOW


class UnusualSourceIp(Rule[UnusualSourceIpParams]):
    key = "auth.unusual_source_ip"
    name = "Login from a new source IP"
    description = (
        "A successful login for an established account (enough prior logins in the baseline "
        "period) from a source IP never seen for that account in the baseline period. "
        "Baselines come from stored events only; no GeoIP or reputation data is used."
    )
    params_model = UnusualSourceIpParams
    categories = frozenset({Category.AUTHENTICATION})
    requires_complete_history = True  # a truncated baseline would flag known IPs as new

    def default_params(self) -> UnusualSourceIpParams:
        return UnusualSourceIpParams()

    def lookback(self, params: UnusualSourceIpParams) -> timedelta:
        return timedelta(days=params.baseline_days, seconds=params.window_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: UnusualSourceIpParams, now: datetime
    ) -> list[Detection]:
        window = timedelta(seconds=params.window_seconds)
        baseline_start = now - timedelta(days=params.baseline_days) - window
        recent_start = now - window
        out: list[Detection] = []
        for user, logins in sorted(_logins_by_user(events).items()):
            seen: set[str] = set()
            prior = 0
            for event in logins:
                if event.timestamp < baseline_start:
                    continue
                first_time = event.source_ip not in seen
                if (
                    first_time
                    and event.timestamp >= recent_start
                    and prior >= params.min_baseline_logins
                ):
                    known = len(seen)
                    out.append(
                        Detection(
                            rule_key=self.key,
                            entity_key=f"user:{user}|ip:{event.source_ip}",
                            title=f"{user} logged in from new source IP {event.source_ip}",
                            description=(
                                f"First login for {user} from {event.source_ip} "
                                f"({event.source_scope.value} address) in the last "
                                f"{params.baseline_days} days; the account had {prior} prior "
                                f"logins from {known} other source IP(s)."
                            ),
                            severity=params.severity,
                            severity_reason=(
                                f"configured severity {params.severity.value}; established "
                                f"account ({prior} prior logins >= {params.min_baseline_logins})"
                            ),
                            first_seen=event.timestamp,
                            last_seen=event.timestamp,
                            count=1,
                            window=window,
                            ips=(event.source_ip,),
                            users=(user,),
                            evidence_event_ids=(event.id,),
                            details={"prior_logins": prior, "known_source_ips": known},
                        )
                    )
                seen.add(event.source_ip)
                prior += 1
        return out
