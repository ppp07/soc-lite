"""Rule contract and the detection result type.

Rules are pure: ``evaluate`` receives normalized events plus validated params and returns
detections. They never touch the database, network or clock (``now`` is passed in), which is
what makes them unit-testable and safe to run against attacker-controlled event content.
"""

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated, ClassVar

from pydantic import BaseModel, ConfigDict, Field

from app.modules.detection.normalization import NormalizedEvent
from app.modules.events.schemas import Category, Severity

MAX_EVIDENCE = 100
MAX_LISTED_ENTITIES = 20


class RuleParams(BaseModel):
    """Base for per-rule parameter models: strict, bounded, immutable."""

    model_config = ConfigDict(extra="forbid", frozen=True)


WindowSeconds = Annotated[int, Field(ge=10, le=86_400)]
# Horizon of the long-window rules (1 hour to 7 days). Deliberately separate from WindowSeconds:
# the global cap for the original rules is unchanged.
HorizonSeconds = Annotated[int, Field(ge=3_600, le=604_800)]


class ScanProfile(StrEnum):
    """Which bounded query feeds a rule."""

    STANDARD = "standard"  # per-rule lookback over recent events (all original rules)
    AUTH_HORIZON = "auth_horizon"  # authentication events over a long horizon, own event cap


class RuleSkipped(Exception):
    """Raised by a rule that cannot give a trustworthy answer (e.g. an entity cap was hit).

    The service reports the rule and reason in the run summary instead of raising alerts from
    partial data.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class Detection:
    rule_key: str
    entity_key: str  # stable id of what was detected, e.g. "ip:203.0.113.9"
    title: str
    description: str
    severity: Severity
    severity_reason: str
    first_seen: datetime
    last_seen: datetime
    count: int
    window: timedelta  # detection window, used for dedup bucketing
    ips: tuple[str, ...]
    users: tuple[str, ...]
    evidence_event_ids: tuple[str, ...]  # first MAX_EVIDENCE matching events
    details: dict[str, int | str]


class Rule[P: RuleParams](ABC):
    key: ClassVar[str]
    name: ClassVar[str]
    description: ClassVar[str]
    params_model: type[P]
    # Event categories the rule can use; None = all. Lets the service fetch less.
    categories: ClassVar[frozenset[Category] | None] = None
    # True when a truncated scan (oldest events dropped) would make results wrong, e.g. a
    # baseline of 'known' values. The service skips such a rule instead of guessing.
    requires_complete_history: ClassVar[bool] = False
    # False = registered but off until an admin enables it (no stored config means disabled).
    enabled_by_default: ClassVar[bool] = True
    scan_profile: ClassVar[ScanProfile] = ScanProfile.STANDARD
    # True = needs ``NormalizedEvent.geo``. The service enriches only for such rules and reports
    # them skipped (``geoip_unavailable``) when no GeoIP database is configured.
    uses_geo: ClassVar[bool] = False

    @abstractmethod
    def default_params(self) -> P: ...

    @abstractmethod
    def lookback(self, params: P) -> timedelta:
        """Minimum history (before ``now``) the rule needs to be correct."""

    @abstractmethod
    def evaluate(
        self, events: Sequence[NormalizedEvent], params: P, now: datetime
    ) -> list[Detection]:
        """``events`` are sorted by (timestamp, id). Must not raise on any normalized input."""


def cap_ids(events: Sequence[NormalizedEvent]) -> tuple[str, ...]:
    return tuple(e.id for e in events[:MAX_EVIDENCE])


def distinct_sorted(values: Sequence[str | None]) -> tuple[str, ...]:
    return tuple(sorted({v for v in values if v})[:MAX_LISTED_ENTITIES])
