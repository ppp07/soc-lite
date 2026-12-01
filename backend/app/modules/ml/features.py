"""Behavioural features: one fixed-width vector per (source IP, time window).

Pure functions over normalized events (no I/O, no clock). Events are attacker-influenced, so
every feature is bounded, log-scaled where it is a count, and forced finite. A window is only
built from a *completed* time bucket (a half-filled current window would look unusually quiet or
bursty and raise false alarms) and only when it holds enough events to say anything at all.
"""

import math
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

import numpy as np
from numpy.typing import NDArray

from app.modules.detection.normalization import NormalizedEvent
from app.modules.detection.rules.base import MAX_EVIDENCE, MAX_LISTED_ENTITIES
from app.modules.detection.windows import bucket_start
from app.modules.events.schemas import Severity

# Bump when the meaning, order or scaling of any feature changes: models trained on an older
# schema are refused rather than silently scoring the wrong columns.
FEATURE_SCHEMA_VERSION = 1
MAX_COUNT = 10_000_000
HIGH_SEVERITIES = frozenset({Severity.HIGH, Severity.CRITICAL})


@dataclass(frozen=True, slots=True)
class FeatureSpec:
    name: str
    label: str  # analyst-facing noun phrase
    kind: Literal["count", "ratio"]  # counts are stored as log1p(count)


FEATURES: tuple[FeatureSpec, ...] = (
    FeatureSpec("event_count", "number of events", "count"),
    FeatureSpec("failure_ratio", "share of failed authentications", "ratio"),
    FeatureSpec("denied_ratio", "share of access denials", "ratio"),
    FeatureSpec("success_ratio", "share of successful events", "ratio"),
    FeatureSpec("distinct_users", "number of distinct accounts", "count"),
    FeatureSpec("distinct_destinations", "number of distinct destination addresses", "count"),
    FeatureSpec("distinct_apps", "number of distinct log sources", "count"),
    FeatureSpec("distinct_actions", "number of distinct action types", "count"),
    FeatureSpec("burstiness", "share of events in the busiest minute", "ratio"),
    FeatureSpec("high_severity_ratio", "share of high or critical events", "ratio"),
)
FEATURE_NAMES: tuple[str, ...] = tuple(f.name for f in FEATURES)
N_FEATURES = len(FEATURES)

Matrix = NDArray[np.float64]


@dataclass(frozen=True, slots=True)
class WindowFeatures:
    entity_key: str  # "ip:203.0.113.9"
    window_start: datetime
    window_end: datetime
    vector: tuple[float, ...]  # model input, same order as FEATURE_NAMES
    event_count: int
    first_seen: datetime
    last_seen: datetime
    usernames: tuple[str, ...]
    event_ids: tuple[str, ...]  # first MAX_EVIDENCE events


def _log_count(value: int) -> float:
    return math.log1p(min(max(value, 0), MAX_COUNT))


def _ratio(part: int, whole: int) -> float:
    return part / whole if whole > 0 else 0.0


def _vector(events: Sequence[NormalizedEvent]) -> tuple[float, ...]:
    n = len(events)
    per_minute = Counter(int(e.timestamp.timestamp()) // 60 for e in events)
    values = (
        _log_count(n),
        _ratio(sum(e.is_failed_auth for e in events), n),
        _ratio(sum(e.is_denied for e in events), n),
        _ratio(sum(e.outcome.value == "success" for e in events), n),
        _log_count(len({e.username for e in events if e.username})),
        _log_count(len({e.destination_ip for e in events if e.destination_ip})),
        _log_count(len({e.source_app for e in events})),
        _log_count(len({e.action for e in events})),
        _ratio(max(per_minute.values()), n),
        _ratio(sum(e.severity in HIGH_SEVERITIES for e in events), n),
    )
    return tuple(v if math.isfinite(v) else 0.0 for v in values)


@dataclass(frozen=True, slots=True)
class WindowBuild:
    windows: list[WindowFeatures]
    skipped_too_few_events: int  # windows with less evidence than min_events
    skipped_incomplete: int  # events in a window that has not finished yet
    truncated: bool  # more windows than ``max_windows``: the busiest were kept


def build_windows(
    events: Sequence[NormalizedEvent],
    *,
    window: timedelta,
    now: datetime,
    min_events: int,
    max_windows: int,
) -> WindowBuild:
    """Group events by (source IP, epoch-aligned bucket) and featurize each completed bucket."""
    groups: dict[tuple[str, datetime], list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        groups[(event.source_ip, bucket_start(event.timestamp, window))].append(event)
    incomplete = too_few = 0
    built: list[WindowFeatures] = []
    for (ip, start), members in groups.items():
        end = start + window
        if end > now:
            incomplete += len(members)
            continue
        if len(members) < min_events:
            too_few += 1
            continue
        members.sort(key=lambda e: (e.timestamp, e.id))
        built.append(
            WindowFeatures(
                entity_key=f"ip:{ip}",
                window_start=start,
                window_end=end,
                vector=_vector(members),
                event_count=len(members),
                first_seen=members[0].timestamp,
                last_seen=members[-1].timestamp,
                usernames=tuple(
                    sorted({e.username for e in members if e.username})[:MAX_LISTED_ENTITIES]
                ),
                event_ids=tuple(e.id for e in members[:MAX_EVIDENCE]),
            )
        )
    built.sort(key=lambda w: (w.window_start, w.entity_key))
    truncated = len(built) > max_windows
    if truncated:
        # Keep the most recent windows: they are the ones an analyst can still act on.
        built = built[-max_windows:]
    return WindowBuild(built, too_few, incomplete, truncated)


def to_matrix(windows: Sequence[WindowFeatures]) -> Matrix:
    if not windows:
        return np.empty((0, N_FEATURES), dtype=np.float64)
    return np.asarray([w.vector for w in windows], dtype=np.float64)


def display_value(spec: FeatureSpec, value: float) -> float:
    """Model-space value back to what an analyst recognises (a count, or a 0-1 share)."""
    return float(np.expm1(value)) if spec.kind == "count" else value
