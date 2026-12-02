"""Background anomaly scoring and its integration with the alert pipeline.

Isolation from the rest of the system (ADR-0006):
  * ``MlScoringService.run`` never raises: every failure becomes a ``RunSummaryOut`` status, so a
    broken model, a corrupt artifact or a bug here cannot stop anything else;
  * it shares no lock or state with ``DetectionService``; the rule engine never calls into it;
  * it runs outside request handling (periodic task, CLI, or an admin-started background task) and
    does the CPU-bound part in a worker thread with bounded input and a timeout;
  * its only effect is an alert document (``source=ml``). Nothing blocks, rejects or modifies
    users, IP addresses or ingestion on the strength of a score.
"""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from bson import ObjectId
from pydantic import ValidationError
from sklearn.ensemble import IsolationForest

from app.core.config import Settings
from app.db.client import Document
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.detection.normalization import normalize_events
from app.modules.detection.repository import AlertsRepository
from app.modules.detection.rules.base import Detection
from app.modules.detection.schemas import AlertStatus, MlAlertInfo, MlContribution
from app.modules.detection.service import fingerprint_for, persist_detection
from app.modules.events.repository import EventsRepository
from app.modules.events.schemas import Severity
from app.modules.ml import model as ml_model
from app.modules.ml.artifacts import ModelIntegrityError, ModelLoadError, ModelStore
from app.modules.ml.features import FEATURES, WindowFeatures, build_windows, to_matrix
from app.modules.ml.repository import MlRepository
from app.modules.ml.schemas import ModelManifest, RunSummaryOut

_logger = structlog.get_logger(__name__)

ML_RULE_KEY = "ml.anomaly"
ML_RULE_NAME = "ML anomaly (Isolation Forest)"
EXPLANATION_NOTE = (
    "The model flags activity that differs from its training baseline. It cannot tell malicious "
    "from unusual-but-legitimate activity, and the listed measures are a baseline comparison, "
    "not an exact account of the model's decision."
)
ADVISORY = "Advisory only: a machine-learning score never blocks or changes anything by itself."


def severity_for(score: float, threshold: float) -> tuple[Severity, str]:
    """Conservative: at most HIGH, never CRITICAL, scaled by how far past the threshold."""
    margin = score - threshold
    if margin >= 0.08:
        severity = Severity.HIGH
    elif margin >= 0.03:
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW
    return severity, (
        f"anomaly score {score:.3f} exceeds the alert threshold {threshold:.3f} by "
        f"{margin:.3f}; machine-learning alerts are advisory and never rated above high"
    )


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def build_detection_and_info(
    window: WindowFeatures, score: float, manifest: ModelManifest
) -> tuple[Detection, MlAlertInfo]:
    baseline = ml_model.Baseline(tuple(manifest.baseline_median), tuple(manifest.baseline_scale))
    contributions = ml_model.explain(window.vector, baseline, FEATURES)
    sentence = ml_model.describe(contributions)
    severity, reason = severity_for(score, manifest.threshold)
    ip = window.entity_key.removeprefix("ip:")
    detection = Detection(
        rule_key=ML_RULE_KEY,
        entity_key=window.entity_key,
        title=f"Unusual activity pattern from {ip}",
        description=f"{sentence} {ADVISORY}",
        severity=severity,
        severity_reason=reason,
        first_seen=window.first_seen,
        last_seen=window.last_seen,
        count=window.event_count,
        window=timedelta(seconds=manifest.window_seconds),
        ips=(ip,),
        users=window.usernames,
        evidence_event_ids=window.event_ids,
        details={"model_version": manifest.version, "anomaly_score": f"{score:.4f}"},
    )
    info = MlAlertInfo(
        model_version=manifest.version,
        anomaly_score=round(score, 4),
        threshold=round(manifest.threshold, 4),
        training_data_kind=str(manifest.training.get("data_kind", "unknown")),
        window_start=window.window_start,
        window_end=window.window_end,
        contributions=[MlContribution(**vars_of(c)) for c in contributions],
        explanation=sentence,
        explanation_note=EXPLANATION_NOTE,
    )
    return detection, info


def vars_of(contribution: ml_model.Contribution) -> dict[str, Any]:
    return {
        "feature": contribution.feature,
        "label": contribution.label,
        "value": contribution.value,
        "baseline": contribution.baseline,
        "z": contribution.z,
        "direction": contribution.direction,
    }


def ml_alert_document(
    detection: Detection, info: MlAlertInfo, manifest: ModelManifest, *, now: datetime
) -> Document:
    return {
        "source": "ml",
        "rule_key": ML_RULE_KEY,
        "rule_name": ML_RULE_NAME,
        "title": detection.title,
        "description": detection.description,
        "severity": detection.severity.value,
        "severity_rank": detection.severity.rank,
        "severity_reason": detection.severity_reason,
        "status": AlertStatus.NEW.value,
        "fingerprint": fingerprint_for(detection),
        "entity_key": detection.entity_key,
        "entities": {"ips": list(detection.ips), "users": list(detection.users)},
        "first_seen": detection.first_seen,
        "last_seen": detection.last_seen,
        "count": detection.count,
        "window_seconds": int(detection.window.total_seconds()),
        "mitre": [],
        "mitre_unmapped_reason": None,
        "evidence_event_ids": _object_ids(detection.evidence_event_ids),
        "rule_params": {
            "threshold": manifest.threshold,
            "window_seconds": manifest.window_seconds,
            "model_version": manifest.version,
        },
        "details": dict(detection.details),
        "ml": info.model_dump(mode="python"),
        "created_at": now,
        "updated_at": now,
    }


def _constant(document: Document) -> Callable[[], Document]:
    return lambda: document


def _object_ids(ids: tuple[str, ...]) -> list[ObjectId]:
    return [ObjectId(i) for i in ids if ObjectId.is_valid(i)]


@dataclass(frozen=True, slots=True)
class _Scored:
    window: WindowFeatures
    score: float


def _score_windows(estimator: IsolationForest, windows: list[WindowFeatures]) -> list[_Scored]:
    """CPU-bound part, run in a worker thread."""
    scores = ml_model.score(estimator, to_matrix(windows))
    return [_Scored(w, float(s)) for w, s in zip(windows, scores, strict=True)]


class MlScoringService:
    def __init__(
        self,
        settings: Settings,
        events: EventsRepository,
        alerts: AlertsRepository,
        ml: MlRepository,
        store: ModelStore,
        audit: AuditService | None = None,
    ) -> None:
        self._audit = audit
        # Integrity failures already audited by this process: (version, sha256, reason). A
        # periodic loop retries a broken model every run; it must not flood the audit log.
        self._reported: set[tuple[str, str, str]] = set()
        self._settings = settings
        self._events = events
        self._alerts = alerts
        self._ml = ml
        self._store = store
        self._loaded: tuple[str, str, IsolationForest] | None = None  # (version, sha256, model)

    async def _model_for(self, manifest: ModelManifest) -> IsolationForest:
        cached = self._loaded
        if cached is not None and cached[0] == manifest.version and cached[1] == manifest.sha256:
            return cached[2]
        estimator = await asyncio.to_thread(self._store.load, manifest)
        self._loaded = (manifest.version, manifest.sha256, estimator)
        self._reported.clear()  # healthy again: a later re-tamper is a new event
        return estimator

    async def _report_integrity(self, reason: str, version: str | None, digest: str = "") -> None:
        """One audit record per distinct failure per process. Best effort, never raises."""
        key = (version or "", digest, reason)
        if key in self._reported:
            return
        self._reported.add(key)
        if self._audit is None:
            return
        try:
            await self._audit.record(
                AuditAction.ML_INTEGRITY_FAILURE,
                AuditOutcome.FAILURE,
                target_type="ml_model",
                target_id=version,
                details={"reason": reason},  # a code only: never paths, hashes or content
            )
        except Exception:
            _logger.error("ml.integrity_audit_failed", exc_info=True)

    async def run(self, now: datetime | None = None) -> RunSummaryOut:
        """Score recent completed windows and raise advisory alerts. Never raises."""
        started = now or datetime.now(UTC)
        try:
            return await self._run(started)
        except asyncio.CancelledError:
            raise
        except Exception:
            _logger.error("ml.run_failed", exc_info=True)
            return RunSummaryOut(status="error", started_at=started, finished_at=datetime.now(UTC))

    def _summary(self, started: datetime, **fields: Any) -> RunSummaryOut:
        return RunSummaryOut(started_at=started, finished_at=datetime.now(UTC), **fields)

    async def _run(self, now: datetime) -> RunSummaryOut:
        settings = self._settings
        if not settings.ml_enabled:
            return self._summary(now, status="disabled")
        try:
            manifest = await self._ml.active_manifest()
        except ValidationError:
            _logger.error("ml.manifest_invalid")
            await self._report_integrity("manifest_invalid", None)
            return self._summary(now, status="model_error")
        if manifest is None:
            return self._summary(now, status="no_model")
        try:
            estimator = await self._model_for(manifest)
        except ModelLoadError as exc:
            _logger.error("ml.model_unusable", version=manifest.version, reason=str(exc))
            if isinstance(exc, ModelIntegrityError):
                await self._report_integrity(exc.reason, manifest.version, manifest.sha256)
            return self._summary(now, status="model_error", model_version=manifest.version)

        window = timedelta(seconds=manifest.window_seconds)
        docs, truncated_scan = await self._events.scan(
            start=now - timedelta(seconds=settings.ml_lookback_seconds) - window,
            end=now,
            categories=None,
            limit=settings.ml_max_events_per_scan,
        )
        events, malformed = normalize_events(docs)
        build = build_windows(
            events,
            window=window,
            now=now,
            min_events=settings.ml_min_events_per_window,
            max_windows=settings.ml_max_windows_per_run,
        )
        common: dict[str, Any] = {
            "model_version": manifest.version,
            "events_scanned": len(docs),
            "events_malformed": malformed,
            "windows_skipped_few_events": build.skipped_too_few_events,
            "windows_truncated": build.truncated or truncated_scan,
        }
        try:
            scored = await asyncio.wait_for(
                asyncio.to_thread(_score_windows, estimator, build.windows),
                timeout=settings.ml_inference_timeout_seconds,
            )
        except TimeoutError:
            _logger.error("ml.inference_timeout", version=manifest.version)
            return self._summary(now, status="timeout", **common)
        except ml_model.ModelError:
            _logger.error("ml.inference_failed", version=manifest.version, exc_info=True)
            return self._summary(now, status="error", **common)

        anomalies = sorted(
            (s for s in scored if s.score >= manifest.threshold), key=lambda s: -s.score
        )
        counts = dict.fromkeys(("created", "updated", "unchanged", "suppressed"), 0)
        errors = capped = 0
        for item in anomalies:
            if counts["created"] >= settings.ml_max_alerts_per_run:
                capped += 1
                continue
            detection, info = build_detection_and_info(item.window, item.score, manifest)
            document = ml_alert_document(detection, info, manifest, now=now)
            try:
                outcome = await persist_detection(
                    self._alerts,
                    detection,
                    _constant(document),
                    now=now,
                    refresh={"ml": document["ml"]},
                )
            except Exception:
                _logger.error("ml.persist_failed", exc_info=True)
                errors += 1
                continue
            counts[outcome] += 1
        _logger.info(
            "ml.run", version=manifest.version, windows=len(scored), anomalies=len(anomalies),
            created=counts["created"], persist_errors=errors,
        )  # fmt: skip
        return self._summary(
            now,
            status="ok",
            windows_scored=len(scored),
            anomalies=len(anomalies),
            alerts_created=counts["created"],
            alerts_updated=counts["updated"],
            alerts_unchanged=counts["unchanged"],
            alerts_suppressed=counts["suppressed"],
            alerts_capped=capped,
            persist_errors=errors,
            **common,
        )


__all__ = ["MlScoringService", "ml_alert_document", "severity_for"]
