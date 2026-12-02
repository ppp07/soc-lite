"""Status, analyst feedback and the admin-triggered background run."""

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import structlog
from pydantic import ValidationError

from app.common.context import ActionContext
from app.common.ids import parse_object_id
from app.core.config import Settings
from app.core.errors import ConflictError, NotFoundError
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository
from app.modules.ml.repository import MlRepository
from app.modules.ml.schemas import (
    ActiveModelInfo,
    FeedbackSummary,
    MlFeedbackIn,
    MlFeedbackOut,
    MlStatus,
    ModelManifest,
    RunSummaryOut,
)
from app.modules.ml.service import MlScoringService

_logger = structlog.get_logger(__name__)
MIN_JUDGED_FOR_PRECISION = 20
STATUS_NOTICE = (
    "Machine-learning alerts are advisory. Metrics marked synthetic come from simulated data and "
    "do not describe accuracy on real traffic."
)


def active_info(manifest: ModelManifest) -> ActiveModelInfo:
    windows = manifest.training.get("windows")
    return ActiveModelInfo(
        version=manifest.version,
        created_at=manifest.created_at,
        threshold=round(manifest.threshold, 4),
        window_seconds=manifest.window_seconds,
        training_data_kind=str(manifest.training.get("data_kind", "unknown")),
        training_windows=windows if isinstance(windows, int) else None,
        evaluation=manifest.metrics,
    )


def summarize_feedback(counts: dict[str, int]) -> FeedbackSummary:
    tp, fp, unsure = (counts.get(k, 0) for k in ("true_positive", "false_positive", "unsure"))
    judged = tp + fp
    precision = round(tp / judged, 4) if judged >= MIN_JUDGED_FOR_PRECISION else None
    return FeedbackSummary(
        total=tp + fp + unsure,
        true_positive=tp,
        false_positive=fp,
        unsure=unsure,
        precision=precision,
        minimum_judged_for_precision=MIN_JUDGED_FOR_PRECISION,
        note=(
            "Analyst verdicts on ML alerts only. Feedback is recorded for review and is never "
            "fed back into the model automatically (that would let anyone steer it)."
            + ("" if precision is not None else " Too few verdicts for a precision figure.")
        ),
    )


class MlRuntimeState:
    """Per-process state: one scoring run at a time, the last result, and running tasks.

    ``starting`` covers the gap between accepting an admin's start request and the run task
    taking the lock (the request awaits its audit record in between). It is set synchronously, so
    a second request in that gap is refused instead of being accepted and then silently skipped.
    Like the lock it is process-local: it does not coordinate several backend processes.
    """

    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        self.starting = False
        self.last_run: RunSummaryOut | None = None
        self.tasks: set[asyncio.Task[Any]] = set()
        self.on_alerts: Callable[[], None] | None = None

    @property
    def busy(self) -> bool:
        return self.lock.locked() or self.starting

    async def run_locked(
        self, scorer: MlScoringService, *, started: bool = False
    ) -> RunSummaryOut | None:
        """Run once unless a run is in flight. ``started`` marks the run an admin request
        already reserved (via ``starting``); every other caller yields to a pending start."""
        try:
            if self.lock.locked() or (self.starting and not started):
                return None
            async with self.lock:
                if started:
                    self.starting = False  # the lock is ours: ``busy`` stays true without it
                summary = await scorer.run()
                self.last_run = summary
        finally:
            if started:
                self.starting = False
        if self.on_alerts is not None and summary.alerts_created + summary.alerts_updated > 0:
            self.on_alerts()
        return summary


class MlService:
    def __init__(
        self,
        settings: Settings,
        ml: MlRepository,
        alerts: AlertsRepository,
        audit: AuditService,
        scorer: MlScoringService,
        state: MlRuntimeState,
    ) -> None:
        self._settings = settings
        self._ml = ml
        self._alerts = alerts
        self._audit = audit
        self._scorer = scorer
        self._state = state

    async def status(self) -> MlStatus:
        manifest: ModelManifest | None = None
        try:
            manifest = await self._ml.active_manifest()
        except ValidationError:
            _logger.error("ml.manifest_invalid")
        return MlStatus(
            enabled=self._settings.ml_enabled,
            running=self._state.lock.locked(),
            model=active_info(manifest) if manifest else None,
            last_run=self._state.last_run,
            feedback=summarize_feedback(await self._ml.feedback_counts()),
            notice=STATUS_NOTICE,
        )

    async def submit_feedback(
        self, alert_id: str, body: MlFeedbackIn, ctx: ActionContext
    ) -> MlFeedbackOut:
        oid = parse_object_id(alert_id)
        alert = await self._alerts.get(oid)
        if alert is None:
            raise NotFoundError
        if alert.get("source") != "ml":
            raise ConflictError("Feedback applies only to alerts raised by the ML detector.")
        ml_info = alert.get("ml")
        version = ml_info.get("model_version") if isinstance(ml_info, dict) else None
        now = datetime.now(UTC)
        await self._ml.upsert_feedback(
            str(oid),
            ctx.actor.id,
            username=ctx.actor.username,
            verdict=body.verdict,
            note=body.note,
            model_version=version if isinstance(version, str) else None,
            now=now,
        )
        await self._audit.record(
            AuditAction.ALERT_ML_FEEDBACK,
            AuditOutcome.SUCCESS,
            actor_id=ctx.actor.id,
            actor_role=ctx.actor.role.value,
            target_type="alert",
            target_id=str(oid),
            ip=ctx.ip,
            request_id=ctx.request_id,
            details={"verdict": body.verdict},  # never the free-text note
        )
        return MlFeedbackOut(
            alert_id=str(oid),
            verdict=body.verdict,
            note=body.note,
            by=ctx.actor.username,
            updated_at=now,
        )

    async def start_run(self, ctx: ActionContext) -> None:
        """Start a scoring run in the background and return immediately (202 for the caller)."""
        if not self._settings.ml_enabled:
            raise ConflictError("ML scoring is disabled (SOC_ML_ENABLED is off).")
        if self._state.busy:
            raise ConflictError("An ML scoring run is already in progress.")
        self._state.starting = True  # synchronously: before any await another request could pass
        try:
            await self._audit.record(
                AuditAction.ML_RUN,
                AuditOutcome.SUCCESS,
                actor_id=ctx.actor.id,
                actor_role=ctx.actor.role.value,
                ip=ctx.ip,
                request_id=ctx.request_id,
            )
            coro = self._state.run_locked(self._scorer, started=True)
            try:
                task = asyncio.create_task(coro)
            except BaseException:
                coro.close()  # never started: do not leave an un-awaited coroutine behind
                raise
        except BaseException:
            self._state.starting = False  # startup failed: nothing owns the reservation
            raise
        self._state.tasks.add(task)  # keep a reference: tasks are only weakly held by the loop
        task.add_done_callback(self._state.tasks.discard)
        task.add_done_callback(self._release_if_never_started)

    def _release_if_never_started(self, task: asyncio.Task[Any]) -> None:
        # A task cancelled before its first step never reaches run_locked, so it cannot clear
        # the reservation itself. (Once the lock was taken ``starting`` is already False.)
        if task.cancelled() and self._state.starting:
            self._state.starting = False
