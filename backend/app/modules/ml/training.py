"""Training entry points (operator CLI only; there is no training or upload API).

Two data sources, always recorded in the manifest and shown on every ML alert:
  * ``synthetic``: the simulated generator in ``synthetic.py``; evaluated with labels
    (precision/recall/FPR), all clearly marked simulated;
  * ``stored_events``: this deployment's own events. There are NO labels, so precision and
    recall are unavailable and reported as such. Windows that already produced a rule-based alert
    are excluded from training (less contamination by known attacks). The newest 20 % of windows
    are held out: the threshold comes from the older 80 % and the holdout reports how many
    windows would have alerted (an upper bound on the false-alert rate if that period was benign).
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import numpy as np
import structlog

from app.core.config import Settings
from app.modules.detection.normalization import normalize_events
from app.modules.detection.repository import AlertsRepository
from app.modules.events.repository import EventsRepository
from app.modules.ml import model as ml_model
from app.modules.ml.artifacts import ModelStore, library_versions
from app.modules.ml.evaluation import EvaluationSetup, run_synthetic_evaluation
from app.modules.ml.features import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    WindowFeatures,
    build_windows,
    to_matrix,
)
from app.modules.ml.repository import MlRepository
from app.modules.ml.schemas import ModelManifest, ModelStatus
from app.modules.ml.service import ML_RULE_KEY

_logger = structlog.get_logger(__name__)
HOLDOUT_FRACTION = 0.2
UNLABELLED_NOTICE = (
    "Trained on this deployment's own unlabelled events. Precision and recall are unavailable: "
    "no ground truth exists. The holdout alert rate is the share of newer windows the model "
    "would have flagged; it is a false-alert upper bound only if that period was benign."
)


def build_manifest(
    fitted: ml_model.FittedModel,
    saved_version: str,
    saved_artifact: str,
    sha256: str,
    size: int,
    *,
    settings: Settings,
    window_seconds: int,
    training: dict[str, Any],
    metrics: dict[str, Any],
    now: datetime,
) -> ModelManifest:
    return ModelManifest(
        version=saved_version,
        artifact=saved_artifact,
        sha256=sha256,
        size_bytes=size,
        status=ModelStatus.ACTIVE,
        created_at=now,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        feature_names=list(FEATURE_NAMES),
        threshold=fitted.threshold,
        baseline_median=list(fitted.baseline.median),
        baseline_scale=list(fitted.baseline.scale),
        window_seconds=window_seconds,
        params={
            "algorithm": "IsolationForest",
            "n_estimators": ml_model.DEFAULT_ESTIMATORS,
            "threshold_quantile": ml_model.DEFAULT_THRESHOLD_QUANTILE,
            "min_events_per_window": settings.ml_min_events_per_window,
        },
        training=training,
        metrics=metrics,
        library_versions=library_versions(),
    )


async def train_synthetic(
    settings: Settings, ml: MlRepository, store: ModelStore, *, now: datetime | None = None
) -> ModelManifest:
    """Train and evaluate on simulated data, then register and activate the model."""
    now = now or datetime.now(UTC)
    setup = EvaluationSetup(
        window_seconds=settings.ml_window_seconds,
        min_events=settings.ml_min_events_per_window,
        min_training_windows=settings.ml_min_training_windows,
    )
    fitted, report = run_synthetic_evaluation(setup)
    saved = store.save(fitted, now=now)
    manifest = build_manifest(
        fitted, saved.version, saved.artifact, saved.sha256, saved.size_bytes,
        settings=settings,
        window_seconds=settings.ml_window_seconds,
        training={
            "data_kind": "synthetic",
            "windows": report["protocol"]["train_windows"],
            "seed": setup.seed,
        },
        metrics=report,
        now=now,
    )  # fmt: skip
    await ml.register_and_activate(manifest)
    return manifest


def _overlaps(w: WindowFeatures, spans: dict[str, list[tuple[datetime, datetime]]]) -> bool:
    ip = w.entity_key.removeprefix("ip:")
    return any(
        first <= w.window_end and last >= w.window_start for first, last in spans.get(ip, ())
    )


async def train_from_stored(
    settings: Settings,
    events: EventsRepository,
    alerts: AlertsRepository,
    ml: MlRepository,
    store: ModelStore,
    *,
    days: int,
    now: datetime | None = None,
) -> ModelManifest:
    now = now or datetime.now(UTC)
    window = timedelta(seconds=settings.ml_window_seconds)
    since = now - timedelta(days=days)
    docs, truncated = await events.scan(
        start=since, end=now, categories=None, limit=settings.ml_max_events_per_scan
    )
    normalized, malformed = normalize_events(docs)
    build = build_windows(
        normalized, window=window, now=now, min_events=settings.ml_min_events_per_window,
        max_windows=1_000_000,
    )  # fmt: skip
    spans: dict[str, list[tuple[datetime, datetime]]] = {}
    for ip, first, last in await alerts.entity_spans(since=since, exclude_rule_key=ML_RULE_KEY):
        spans.setdefault(ip, []).append((first, last))
    clean = [w for w in build.windows if not _overlaps(w, spans)]
    excluded = len(build.windows) - len(clean)
    cut = int(len(clean) * (1 - HOLDOUT_FRACTION))
    train_windows, holdout = clean[:cut], clean[cut:]  # sorted by time: holdout is the newest
    # Raises InsufficientTrainingDataError before anything is written when data is too thin.
    fitted = ml_model.train(to_matrix(train_windows), min_windows=settings.ml_min_training_windows)
    holdout_rate: float | None = None
    if holdout:
        scores = ml_model.score(fitted.estimator, to_matrix(holdout))
        holdout_rate = round(float(np.mean(scores >= fitted.threshold)), 4)
    saved = store.save(fitted, now=now)
    manifest = build_manifest(
        fitted, saved.version, saved.artifact, saved.sha256, saved.size_bytes,
        settings=settings,
        window_seconds=settings.ml_window_seconds,
        training={
            "data_kind": "stored_events",
            "windows": len(train_windows),
            "holdout_windows": len(holdout),
            "excluded_windows_with_rule_alerts": excluded,
            "events_malformed": malformed,
            "scan_truncated": truncated,
            "period_start": since,
            "period_end": now,
        },
        metrics={
            "data_kind": "stored_events",
            "notice": UNLABELLED_NOTICE,
            "metrics": {
                "precision": None, "recall": None, "false_positive_rate": None,
                "holdout_alert_rate": holdout_rate,
            },
        },
        now=now,
    )  # fmt: skip
    await ml.register_and_activate(manifest)
    return manifest
