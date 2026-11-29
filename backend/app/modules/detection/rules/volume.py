"""Volume and denial rules, grouped per source IP."""

from collections.abc import Sequence
from datetime import datetime, timedelta
from itertools import groupby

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
from app.modules.detection.windows import find_bursts
from app.modules.events.schemas import Severity


class VolumeParams(RuleParams):
    window_seconds: WindowSeconds = 60
    severity: SeverityPolicy
    min_event_severity: Severity = Severity.INFO  # only events at/above this are counted


class _PerIpBurst(Rule[VolumeParams]):
    params_model = VolumeParams
    noun: str
    summary: str

    def matches(self, event: NormalizedEvent, params: VolumeParams) -> bool:
        return event.severity.rank >= params.min_event_severity.rank

    def lookback(self, params: VolumeParams) -> timedelta:
        return timedelta(seconds=params.window_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: VolumeParams, now: datetime
    ) -> list[Detection]:
        _ = now
        window = timedelta(seconds=params.window_seconds)
        threshold = params.severity.tiers[0].min_count
        selected = sorted(
            (e for e in events if self.matches(e, params)),
            key=lambda e: (e.source_ip, e.timestamp, e.id),
        )
        out: list[Detection] = []
        for ip, grouped in groupby(selected, key=lambda e: e.source_ip):
            group = list(grouped)
            for burst in find_bursts([e.timestamp for e in group], window, threshold):
                hits = group[burst.start : burst.stop]
                classified = params.severity.classify(len(hits), noun=self.noun)
                if classified is None:  # pragma: no cover
                    continue
                severity, reason = classified
                apps = distinct_sorted([e.source_app for e in hits])
                out.append(
                    Detection(
                        rule_key=self.key,
                        entity_key=f"ip:{ip}",
                        title=f"{len(hits)} {self.summary} from {ip}",
                        description=(
                            f"{len(hits)} {self.noun} from {ip} between "
                            f"{hits[0].timestamp.isoformat()} and {hits[-1].timestamp.isoformat()} "
                            f"(window {params.window_seconds}s) across {len(apps)} source app(s)."
                        ),
                        severity=severity,
                        severity_reason=reason,
                        first_seen=hits[0].timestamp,
                        last_seen=hits[-1].timestamp,
                        count=len(hits),
                        window=window,
                        ips=(ip,),
                        users=distinct_sorted([e.username for e in hits]),
                        evidence_event_ids=cap_ids(hits),
                        details={"source_apps": ",".join(apps)},
                    )
                )
        return out


class HighVolume(_PerIpBurst):
    key = "events.high_volume"
    name = "High-volume security events"
    description = (
        "An unusually large number of events from one source IP within a short window. "
        "Noisy hosts and chatty collectors trigger this too: raise min_event_severity or "
        "the thresholds to suit the environment."
    )
    noun = "events"
    summary = "events"

    def default_params(self) -> VolumeParams:
        return VolumeParams(
            window_seconds=60,
            severity=policy((300, Severity.INFO), (1000, Severity.LOW), (5000, Severity.MEDIUM)),
        )


class RepeatedDenied(_PerIpBurst):
    key = "access.repeated_denied"
    name = "Repeated denied or unauthorized access"
    description = (
        "Repeated non-authentication events marked as denied, either by HTTP status "
        "(metadata.status_code 401/403) or by an action name containing a denial marker. "
        "Failed logins are covered by the authentication rules and are excluded here."
    )
    noun = "denied or unauthorized access events"
    summary = "denied or unauthorized access events"

    def matches(self, event: NormalizedEvent, params: VolumeParams) -> bool:
        return event.is_denied and super().matches(event, params)

    def default_params(self) -> VolumeParams:
        return VolumeParams(
            window_seconds=300,
            severity=policy((10, Severity.LOW), (30, Severity.MEDIUM), (100, Severity.HIGH)),
        )
