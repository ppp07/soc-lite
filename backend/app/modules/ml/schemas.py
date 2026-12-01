"""Manifest, status and feedback shapes for the ML module."""

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from app.modules.events.schemas import strip_control_chars

MODEL_NAME = "isolation_forest"
VERSION_PATTERN = r"^if-[0-9]{8}t[0-9]{6}z-[0-9a-f]{8}$"
ARTIFACT_PATTERN = r"^if-[0-9]{8}t[0-9]{6}z-[0-9a-f]{8}\.joblib$"

DataKind = Literal["synthetic", "stored_events"]


class ModelStatus(StrEnum):
    ACTIVE = "active"
    RETIRED = "retired"


class ModelManifest(BaseModel):
    """The trusted record of a model artifact: where it is, and the hash it must match.

    Lives in MongoDB (``ml_models``), a different trust domain from the model directory: someone
    who can only write files cannot make a swapped artifact verify. Threshold, baseline and
    feature order live here too, so the pickled artifact carries nothing but the estimator.
    """

    model_config = ConfigDict(extra="forbid")

    version: Annotated[str, StringConstraints(pattern=VERSION_PATTERN)]
    artifact: Annotated[str, StringConstraints(pattern=ARTIFACT_PATTERN)]
    sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    size_bytes: int = Field(ge=1)
    status: ModelStatus
    created_at: datetime
    feature_schema_version: int
    feature_names: list[str]
    threshold: float
    baseline_median: list[float]
    baseline_scale: list[float]
    window_seconds: int
    params: dict[str, Any]
    training: dict[str, Any]  # data_kind, window counts, period; never event content
    metrics: dict[str, Any]
    library_versions: dict[str, str]


FeedbackVerdict = Literal["true_positive", "false_positive", "unsure"]


class MlFeedbackIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: FeedbackVerdict
    note: (
        Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
        | None
    ) = None

    @field_validator("note", mode="before")
    @classmethod
    def _clean(cls, value: object) -> object:
        # Same hygiene as other free text: control characters (log forging, terminal escapes)
        # are replaced; a note that is only whitespace/controls is rejected as empty.
        return strip_control_chars(value) if isinstance(value, str) else value


class MlFeedbackOut(BaseModel):
    alert_id: str
    verdict: FeedbackVerdict
    note: str | None
    by: str
    updated_at: datetime


class FeedbackSummary(BaseModel):
    total: int
    true_positive: int
    false_positive: int
    unsure: int
    # Share of judged alerts that were real. ``None`` until enough alerts have been judged:
    # a handful of verdicts is not a measurement.
    precision: float | None
    minimum_judged_for_precision: int
    note: str


class ActiveModelInfo(BaseModel):
    version: str
    created_at: datetime
    threshold: float
    window_seconds: int
    training_data_kind: str
    training_windows: int | None
    evaluation: dict[str, Any]


class RunSummaryOut(BaseModel):
    status: Literal["ok", "no_model", "model_error", "timeout", "error", "disabled"]
    started_at: datetime
    finished_at: datetime
    model_version: str | None = None
    events_scanned: int = 0
    events_malformed: int = 0
    windows_scored: int = 0
    windows_skipped_few_events: int = 0
    windows_truncated: bool = False
    anomalies: int = 0
    alerts_created: int = 0
    alerts_updated: int = 0
    alerts_unchanged: int = 0
    alerts_suppressed: int = 0
    alerts_capped: int = 0
    persist_errors: int = 0


class MlStatus(BaseModel):
    enabled: bool
    running: bool
    advisory_only: Literal[True] = True
    model: ActiveModelInfo | None
    last_run: RunSummaryOut | None
    feedback: FeedbackSummary
    notice: str
