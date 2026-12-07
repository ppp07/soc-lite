"""Geographic authentication rules (ADR-0017): a new country and impossible travel.

Both are *weak signals*. A GeoIP database places an address block, not a person: VPNs, mobile
carriers, corporate egress, CGNAT and stale or wrong records all produce "travel" and "new
countries" for honest users. So:

* events without a resolved location are ignored, never treated as suspicious;
* both rules ship disabled, start at Low/Medium and say in the alert what was compared;
* the only escalation is *context that is independent of geography*: repeated failures from the
  same source address shortly before the successful login (what ``auth.success_after_failures``
  also looks for). Nothing here proves compromise and nothing acts on an account or address.

Both need ``metadata.username``; events without one are ignored (no baseline to compare with).
"""

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timedelta
from itertools import pairwise

from pydantic import Field, model_validator

from app.modules.detection.normalization import NormalizedEvent
from app.modules.detection.rules.base import (
    Detection,
    Rule,
    RuleParams,
    WindowSeconds,
    cap_ids,
)
from app.modules.events.schemas import Category, Severity
from app.modules.geoip.resolver import GeoLocation, haversine_km

MAX_TRACKED_FAILURE_IPS = 50_000


class _Escalation(RuleParams):
    """Shared by both rules: failures from the login's own source IP raise the severity."""

    severity: Severity = Severity.LOW
    escalated_severity: Severity = Severity.HIGH
    failures_before_escalation: int = Field(
        default=5,
        ge=1,
        le=1000,
        description="Failed logins from the same source IP, shortly before the success, that "
        "raise the alert to the escalated severity.",
    )
    failure_window_seconds: WindowSeconds = Field(
        default=600, description="How far before the success those failures are counted."
    )

    @model_validator(mode="after")
    def _escalation_not_lower(self) -> "_Escalation":
        if self.escalated_severity.rank < self.severity.rank:
            msg = "escalated_severity must not be lower than severity"
            raise ValueError(msg)
        return self


class FailureIndex:
    """Failed authentications per source IP, for 'failures right before this login' context."""

    def __init__(self, events: Sequence[NormalizedEvent]) -> None:
        by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for e in events:  # sorted input keeps each list sorted
            if e.is_failed_auth and (e.source_ip in by_ip or len(by_ip) < MAX_TRACKED_FAILURE_IPS):
                by_ip[e.source_ip].append(e)
        self._by_ip = by_ip
        self._times = {ip: [e.timestamp for e in v] for ip, v in by_ip.items()}

    def before(self, login: NormalizedEvent, window: timedelta) -> list[NormalizedEvent]:
        times = self._times.get(login.source_ip)
        if not times:
            return []
        lo = bisect_left(times, login.timestamp - window)
        hi = bisect_left(times, login.timestamp)  # strictly earlier than the success
        return self._by_ip[login.source_ip][lo:hi]


def _severity(params: _Escalation, failures: int, base_reason: str) -> tuple[Severity, str]:
    if failures >= params.failures_before_escalation:
        return params.escalated_severity, (
            f"{base_reason}; escalated to {params.escalated_severity.value} because "
            f"{failures} failed logins from the same source IP preceded the success "
            f"(>= {params.failures_before_escalation} within {params.failure_window_seconds}s)"
        )
    return params.severity, f"{base_reason}; configured severity {params.severity.value}"


def _place(geo: GeoLocation) -> str:
    parts = [p for p in (geo.city, geo.country or geo.country_code) if p]
    return ", ".join(parts)


def _geo_logins(events: Sequence[NormalizedEvent]) -> dict[str, list[NormalizedEvent]]:
    grouped: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for e in events:
        if e.is_successful_auth and e.username is not None and e.geo is not None:
            grouped[e.username].append(e)
    return grouped


class NewCountryLoginParams(_Escalation):
    window_seconds: WindowSeconds = 3600  # how recent a first-seen country must be to alert
    baseline_days: int = Field(default=30, ge=1, le=90)
    min_baseline_logins: int = Field(
        default=5,
        ge=1,
        le=10_000,
        description="Earlier logins with a known location needed before an account counts as "
        "established.",
    )


class NewCountryLogin(Rule[NewCountryLoginParams]):
    key = "auth.new_country_login"
    name = "Login from a new country"
    description = (
        "A successful login for an established account from a country not seen for that "
        "account in the baseline period. Needs a GeoIP database. Locations are estimates and "
        "VPNs, travel and mobile networks cause benign hits; a single new country is a weak "
        "signal and is Low unless failed logins from the same IP came first."
    )
    params_model = NewCountryLoginParams
    categories = frozenset({Category.AUTHENTICATION})
    requires_complete_history = True  # a truncated baseline would flag known countries as new
    enabled_by_default = False
    uses_geo = True

    def default_params(self) -> NewCountryLoginParams:
        return NewCountryLoginParams()

    def lookback(self, params: NewCountryLoginParams) -> timedelta:
        return timedelta(days=params.baseline_days, seconds=params.window_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: NewCountryLoginParams, now: datetime
    ) -> list[Detection]:
        window = timedelta(seconds=params.window_seconds)
        baseline_start = now - timedelta(days=params.baseline_days) - window
        recent_start = now - window
        failures = FailureIndex(events)
        failure_window = timedelta(seconds=params.failure_window_seconds)
        out: list[Detection] = []
        for user, logins in sorted(_geo_logins(events).items()):
            seen: dict[str, int] = {}  # country code -> logins from it
            prior = 0
            for event in logins:
                geo = event.geo
                if geo is None or event.timestamp < baseline_start:
                    continue
                if (
                    geo.country_code not in seen
                    and event.timestamp >= recent_start
                    and prior >= params.min_baseline_logins
                ):
                    out.append(
                        self._detect(
                            user,
                            event,
                            geo,
                            seen,
                            prior,
                            params,
                            window,
                            failures.before(event, failure_window),
                        )
                    )
                seen[geo.country_code] = seen.get(geo.country_code, 0) + 1
                prior += 1
        return out

    def _detect(
        self,
        user: str,
        event: NormalizedEvent,
        geo: GeoLocation,
        seen: dict[str, int],
        prior: int,
        params: NewCountryLoginParams,
        window: timedelta,
        failed: list[NormalizedEvent],
    ) -> Detection:
        known = ", ".join(sorted(seen)[:10])
        severity, reason = _severity(
            params,
            len(failed),
            f"first login for an established account ({prior} earlier located logins >= "
            f"{params.min_baseline_logins}) from country {geo.country_code}",
        )
        return Detection(
            rule_key=self.key,
            entity_key=f"user:{user}|country:{geo.country_code}",
            title=f"{user} logged in from a new country ({geo.country_code})",
            description=(
                f"{user} authenticated from {event.source_ip} (estimated {_place(geo)}), a "
                f"country not seen for this account in the last {params.baseline_days} days. "
                f"Earlier located logins: {prior} from {len(seen)} country(ies) ({known}). "
                "GeoIP is an estimate; a VPN, mobile network or travel can explain this."
                + (f" {len(failed)} failed login(s) from this IP preceded it." if failed else "")
            ),
            severity=severity,
            severity_reason=reason,
            first_seen=event.timestamp,
            last_seen=event.timestamp,
            count=1,
            window=window,
            ips=(event.source_ip,),
            users=(user,),
            evidence_event_ids=cap_ids([*failed[-20:], event]),
            details={
                "country": geo.country_code,
                "known_countries": known,
                "prior_located_logins": prior,
                "failures_before_success": len(failed),
            },
        )


class ImpossibleTravelParams(_Escalation):
    window_seconds: WindowSeconds = Field(
        default=43_200, description="Only consecutive logins at most this far apart are compared."
    )
    max_speed_kmh: int = Field(
        default=900,
        ge=100,
        le=2000,
        description="Implied speed above this is 'impossible' (airliner cruising speed).",
    )
    min_distance_km: int = Field(
        default=500,
        ge=50,
        le=20_000,
        description="Pairs closer than this are ignored: city-level GeoIP error is larger.",
    )
    default_accuracy_km: int = Field(
        default=100,
        ge=0,
        le=1000,
        description="Location uncertainty assumed when the database gives no accuracy radius. "
        "Each location's radius is subtracted from the distance before the speed is computed.",
    )
    severity: Severity = Severity.MEDIUM


class ImpossibleTravel(Rule[ImpossibleTravelParams]):
    key = "auth.impossible_travel"
    name = "Impossible travel between logins"
    description = (
        "Two consecutive successful logins for one account from places so far apart that the "
        "implied speed exceeds an airliner's, after subtracting each location's estimated "
        "accuracy radius. Needs a GeoIP database. VPNs, proxies, mobile carriers and wrong "
        "records produce benign hits; treat it as a prompt to ask the user, not as proof."
    )
    params_model = ImpossibleTravelParams
    categories = frozenset({Category.AUTHENTICATION})
    enabled_by_default = False
    uses_geo = True

    def default_params(self) -> ImpossibleTravelParams:
        return ImpossibleTravelParams()

    def lookback(self, params: ImpossibleTravelParams) -> timedelta:
        return timedelta(seconds=params.window_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: ImpossibleTravelParams, now: datetime
    ) -> list[Detection]:
        _ = now
        window = timedelta(seconds=params.window_seconds)
        failures = FailureIndex(events)
        failure_window = timedelta(seconds=params.failure_window_seconds)
        out: list[Detection] = []
        for user, logins in sorted(_geo_logins(events).items()):
            for first, second in pairwise(logins):
                detection = self._pair(
                    user,
                    first,
                    second,
                    params,
                    window,
                    failures.before(second, failure_window),
                )
                if detection is not None:
                    out.append(detection)
        return out

    def _pair(
        self,
        user: str,
        first: NormalizedEvent,
        second: NormalizedEvent,
        params: ImpossibleTravelParams,
        window: timedelta,
        failed: list[NormalizedEvent],
    ) -> Detection | None:
        a, b = first.geo, second.geo
        elapsed = second.timestamp - first.timestamp
        if (
            a is None
            or b is None
            or elapsed > window
            or first.source_ip == second.source_ip
            or a.latitude is None
            or a.longitude is None
            or b.latitude is None
            or b.longitude is None
        ):
            return None
        distance = haversine_km(a.latitude, a.longitude, b.latitude, b.longitude)
        if distance < params.min_distance_km:
            return None
        radius_a = (
            a.accuracy_radius_km if a.accuracy_radius_km is not None else params.default_accuracy_km
        )
        radius_b = (
            b.accuracy_radius_km if b.accuracy_radius_km is not None else params.default_accuracy_km
        )
        effective = max(0.0, distance - radius_a - radius_b)
        hours = max(elapsed.total_seconds(), 60.0) / 3600  # floor: avoid dividing by ~0
        speed = effective / hours
        if speed <= params.max_speed_kmh:
            return None
        severity, reason = _severity(
            params,
            len(failed),
            f"implied speed {speed:.0f} km/h exceeds {params.max_speed_kmh} km/h "
            f"({effective:.0f} km after subtracting {radius_a + radius_b} km of location "
            f"uncertainty)",
        )
        minutes = int(elapsed.total_seconds() // 60)
        return Detection(
            rule_key=self.key,
            entity_key=f"user:{user}|travel:{first.source_ip}>{second.source_ip}",
            title=(
                f"{user}: logins from {a.country_code} and {b.country_code} "
                f"{minutes} min apart (~{distance:.0f} km)"
            ),
            description=(
                f"{user} logged in from {first.source_ip} (estimated {_place(a)}) at "
                f"{first.timestamp.isoformat()} and from {second.source_ip} (estimated "
                f"{_place(b)}) {minutes} minutes later: {distance:.0f} km apart, "
                f"{effective:.0f} km after accounting for GeoIP accuracy, an implied "
                f"{speed:.0f} km/h. GeoIP is an estimate; a VPN, proxy or mobile network can "
                "explain this."
                + (
                    f" {len(failed)} failed login(s) from the second IP preceded it."
                    if failed
                    else ""
                )
            ),
            severity=severity,
            severity_reason=reason,
            first_seen=first.timestamp,
            last_seen=second.timestamp,
            count=2,
            window=window,
            ips=tuple(sorted({first.source_ip, second.source_ip})),
            users=(user,),
            evidence_event_ids=cap_ids([first, *failed[-20:], second]),
            details={
                "from_country": a.country_code,
                "to_country": b.country_code,
                "distance_km": round(distance),
                "effective_distance_km": round(effective),
                "elapsed_minutes": minutes,
                "implied_speed_kmh": round(speed),
                "max_speed_kmh": params.max_speed_kmh,
                "accuracy_assumed_km": radius_a + radius_b,
                "failures_before_success": len(failed),
            },
        )
