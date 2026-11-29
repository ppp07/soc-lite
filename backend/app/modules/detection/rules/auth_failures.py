"""Failed-authentication rules: repeated failures, brute force, success after failures."""

from bisect import bisect_left
from collections.abc import Sequence
from datetime import datetime, timedelta
from itertools import groupby

from pydantic import Field

from app.modules.detection.normalization import NormalizedEvent
from app.modules.detection.rules.base import (
    MAX_EVIDENCE,
    Detection,
    Rule,
    RuleParams,
    WindowSeconds,
    cap_ids,
    distinct_sorted,
)
from app.modules.detection.severity import SeverityPolicy, policy
from app.modules.detection.windows import find_bursts
from app.modules.events.schemas import Category, Severity


class FailedAuthParams(RuleParams):
    window_seconds: WindowSeconds = 300
    severity: SeverityPolicy


def _by_ip(events: Sequence[NormalizedEvent]) -> list[tuple[str, list[NormalizedEvent]]]:
    ordered = sorted(events, key=lambda e: (e.source_ip, e.timestamp, e.id))
    return [(ip, list(group)) for ip, group in groupby(ordered, key=lambda e: e.source_ip)]


class _FailedAuthByIp(Rule[FailedAuthParams]):
    """Common logic: bursts of failed authentications from one source IP."""

    params_model = FailedAuthParams
    categories = frozenset({Category.AUTHENTICATION})
    noun = "failed authentications"
    summary = "failed authentications"

    def lookback(self, params: FailedAuthParams) -> timedelta:
        return timedelta(seconds=params.window_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: FailedAuthParams, now: datetime
    ) -> list[Detection]:
        _ = now
        window = timedelta(seconds=params.window_seconds)
        threshold = params.severity.tiers[0].min_count
        out: list[Detection] = []
        for ip, group in _by_ip([e for e in events if e.is_failed_auth]):
            for burst in find_bursts([e.timestamp for e in group], window, threshold):
                hits = group[burst.start : burst.stop]
                classified = params.severity.classify(len(hits), noun=self.noun)
                if classified is None:  # pragma: no cover - burst implies threshold reached
                    continue
                severity, reason = classified
                users = distinct_sorted([e.username for e in hits])
                out.append(
                    Detection(
                        rule_key=self.key,
                        entity_key=f"ip:{ip}",
                        title=f"{len(hits)} {self.summary} from {ip}",
                        description=(
                            f"{len(hits)} {self.noun} from {ip} between "
                            f"{hits[0].timestamp.isoformat()} and {hits[-1].timestamp.isoformat()} "
                            f"(window {params.window_seconds}s)."
                        ),
                        severity=severity,
                        severity_reason=reason,
                        first_seen=hits[0].timestamp,
                        last_seen=hits[-1].timestamp,
                        count=len(hits),
                        window=window,
                        ips=(ip,),
                        users=users,
                        evidence_event_ids=cap_ids(hits),
                        details={"distinct_usernames": len(users)},
                    )
                )
        return out


class RepeatedFailedLogin(_FailedAuthByIp):
    key = "auth.repeated_failed_login"
    name = "Repeated failed logins"
    description = (
        "Several failed authentication events from one source IP within a short window. "
        "Low-volume signal that is often a mistyped password; sustained volume escalates "
        "to auth.brute_force."
    )

    def default_params(self) -> FailedAuthParams:
        return FailedAuthParams(
            window_seconds=300,
            severity=policy((5, Severity.LOW), (10, Severity.MEDIUM)),
        )


class BruteForce(_FailedAuthByIp):
    key = "auth.brute_force"
    name = "Potential brute-force attack"
    description = (
        "A high volume of failed authentication events from one source IP within a short "
        "window, consistent with automated credential guessing."
    )
    noun = "failed authentications (potential brute force)"
    summary = "failed authentications (potential brute force)"

    def default_params(self) -> FailedAuthParams:
        return FailedAuthParams(
            window_seconds=300,
            severity=policy((20, Severity.HIGH), (100, Severity.CRITICAL)),
        )


class SuccessAfterFailuresParams(RuleParams):
    window_seconds: WindowSeconds = 600
    # Tiers are keyed on the number of preceding failures.
    severity: SeverityPolicy
    require_same_username: bool = Field(
        default=False,
        description="Only alert when the success uses a username that also failed "
        "(needs metadata.username; events without one never satisfy this).",
    )


class SuccessAfterFailures(Rule[SuccessAfterFailuresParams]):
    key = "auth.success_after_failures"
    name = "Successful login after repeated failures"
    description = (
        "A successful authentication from a source IP shortly after a burst of failures "
        "from the same IP: the pattern of a guessing attempt that succeeded."
    )
    params_model = SuccessAfterFailuresParams
    categories = frozenset({Category.AUTHENTICATION})

    def default_params(self) -> SuccessAfterFailuresParams:
        return SuccessAfterFailuresParams(
            window_seconds=600,
            severity=policy((10, Severity.HIGH), (30, Severity.CRITICAL)),
        )

    def lookback(self, params: SuccessAfterFailuresParams) -> timedelta:
        return timedelta(seconds=2 * params.window_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: SuccessAfterFailuresParams, now: datetime
    ) -> list[Detection]:
        _ = now
        window = timedelta(seconds=params.window_seconds)
        threshold = params.severity.tiers[0].min_count
        out: list[Detection] = []
        relevant = [e for e in events if e.is_failed_auth or e.is_successful_auth]
        for ip, group in _by_ip(relevant):
            failures = [e for e in group if e.is_failed_auth]
            successes = [e for e in group if e.is_successful_auth]
            if not successes:
                continue
            success_times = [e.timestamp for e in successes]
            for burst in find_bursts([e.timestamp for e in failures], window, threshold):
                hits = failures[burst.start : burst.stop]
                burst_users = {h.username for h in hits if h.username is not None}
                # The threshold-th failure is the earliest point the burst qualifies; a success
                # anywhere from there to ``window`` after the burst's end counts, including one
                # in the middle of it (stuffing IPs keep failing on other accounts afterwards).
                qualified_at = hits[threshold - 1].timestamp
                deadline = hits[-1].timestamp + window
                winner = None
                for success in successes[bisect_left(success_times, qualified_at) :]:
                    if success.timestamp > deadline:
                        break
                    if not params.require_same_username or (
                        success.username is not None and success.username in burst_users
                    ):
                        winner = success
                        break
                if winner is None:
                    continue
                before = [h for h in hits if h.timestamp <= winner.timestamp]
                classified = params.severity.classify(len(before), noun="failed authentications")
                if (
                    classified is None
                ):  # pragma: no cover - winner is after the threshold-th failure
                    continue
                severity, reason = classified
                users = distinct_sorted([*(h.username for h in before), winner.username])
                same_user = winner.username is not None and winner.username in burst_users
                out.append(
                    Detection(
                        rule_key=self.key,
                        entity_key=f"ip:{ip}",
                        title=f"Successful login from {ip} after {len(before)} failures",
                        description=(
                            f"{ip} failed authentication {len(before)} times, then succeeded at "
                            f"{winner.timestamp.isoformat()}"
                            + (" using a username that had failed." if same_user else ".")
                        ),
                        severity=severity,
                        severity_reason=reason,
                        first_seen=before[0].timestamp,
                        last_seen=winner.timestamp,
                        count=len(before) + 1,
                        window=window,
                        ips=(ip,),
                        users=users,
                        evidence_event_ids=cap_ids([*before[: MAX_EVIDENCE - 1], winner]),
                        details={
                            "failures": len(before),
                            "success_event_id": winner.id,
                            "same_username": "yes" if same_user else "unknown_or_no",
                        },
                    )
                )
        return out
