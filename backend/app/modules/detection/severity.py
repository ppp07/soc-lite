"""Explainable, configurable severity classification.

A policy is an ordered ladder of tiers: "at least N matching events -> severity S". The tier
that applied is returned with a human-readable reason that is stored on the alert, so an
analyst can see why something is High rather than Medium and an admin can change the ladder.
"""

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.modules.events.schemas import Severity

MAX_TIERS = 6
MAX_THRESHOLD = 1_000_000


class SeverityTier(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    min_count: int = Field(ge=1, le=MAX_THRESHOLD)
    severity: Severity


class SeverityPolicy(BaseModel):
    """Tiers must be strictly increasing in both ``min_count`` and severity."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tiers: tuple[SeverityTier, ...] = Field(min_length=1, max_length=MAX_TIERS)

    @model_validator(mode="after")
    def _ordered(self) -> "SeverityPolicy":
        for lower, upper in zip(self.tiers, self.tiers[1:], strict=False):
            if upper.min_count <= lower.min_count or upper.severity.rank <= lower.severity.rank:
                msg = "severity tiers must increase in both min_count and severity"
                raise ValueError(msg)
        return self

    def classify(self, count: int, *, noun: str = "events") -> tuple[Severity, str] | None:
        """Severity and explanation for ``count``, or None when below the first tier."""
        matched: SeverityTier | None = None
        for tier in self.tiers:
            if count >= tier.min_count:
                matched = tier
        if matched is None:
            return None
        return matched.severity, (
            f"{count} {noun} met the {matched.severity.value} tier (>= {matched.min_count})"
        )


def policy(*tiers: tuple[int, Severity]) -> SeverityPolicy:
    return SeverityPolicy(tiers=tuple(SeverityTier(min_count=c, severity=s) for c, s in tiers))
