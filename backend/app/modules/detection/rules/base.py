"""Rule contract and the detection result type.

Rules are pure: ``evaluate`` receives normalized events plus validated params and returns
detections. They never touch the database, network or clock (``now`` is passed in), which is
what makes them unit-testable and safe to run against attacker-controlled event content.
"""

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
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
