"""The real ML scoring pipeline under repetition, overlap and failure.

Everything here goes through the real ``MlScoringService`` (scan -> windows -> inference ->
``persist_detection`` -> MongoDB). Only the model's *scores* are pinned, so each scenario has an
exact, reproducible outcome; training, feature extraction and the model are untouched.

Scores come from a model trained on SYNTHETIC data, so these tests prove the plumbing, not
accuracy on real traffic. Synchronisation uses events, never sleeps.
"""

import asyncio
import types
from datetime import UTC, datetime, timedelta
from typing import Any

import numpy as np
import pytest
from pymongo.errors import AutoReconnect
from structlog.testing import capture_logs

from app.common.context import ActionContext
from app.core.errors import ConflictError
from app.db.indexes import ALERTS, EVENTS
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository
from app.modules.detection.schemas import AlertStatus
from app.modules.events.repository import EventsRepository
from app.modules.ml import model as ml_model
from app.modules.ml.schemas import RunSummaryOut
from app.modules.ml.service import ML_RULE_KEY, MlScoringService
from app.modules.ml.service_status import MlRuntimeState, MlService
from app.modules.users.schemas import Role, UserRecord
from tests.integration import test_ml_scoring as base
from tests.integration.test_ml_scoring import NOW, Stack, event_doc, ml_alerts, register

pytestmark = [pytest.mark.mongo, pytest.mark.anyio]

# Reuse the real-stack fixtures (real MongoDB, unique database per test, a real trained model).
ml_settings = base.ml_settings
trained = base.trained
stack = base.stack

GUARD = 30  # seconds: the upper bound of a wait that should end immediately
IP = "203.0.113.9"


def pin_scores(monkeypatch: pytest.MonkeyPatch, value: float) -> None:
    """Every window scores exactly ``value``: controlled model output, real everything else."""

    def score(_estimator: object, matrix: Any) -> Any:
        return np.full(len(matrix), value)

    monkeypatch.setattr(ml_model, "score", score)


async def attack(stack: Stack, *, offset: int, n: int, ip: str = IP) -> list[Any]:
    start = NOW - timedelta(minutes=40)  # inside one completed 15-minute window
    docs = [
        event_doc(start + timedelta(seconds=offset + i), ip=ip, metadata={"username": f"u{i % 2}"})
        for i in range(n)
    ]
    result = await stack.database[EVENTS].insert_many(docs)
    return list(result.inserted_ids)


async def the_alert(stack: Stack) -> dict[str, Any]:
    [alert] = await ml_alerts(stack, entity_key=f"ip:{IP}")
    return alert


# ------------------------------------------------------------------------------- merging


async def test_new_evidence_in_a_scored_window_merges_into_the_one_alert(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.01)
    first_ids = await attack(stack, offset=0, n=30)
    created = await stack.scorer.run(NOW)
    assert created.alerts_created == 1
    before = await the_alert(stack)

    more_ids = await attack(stack, offset=60, n=30)  # the same window gains late evidence
    merged = await stack.scorer.run(NOW + timedelta(minutes=1))

    assert (merged.alerts_created, merged.alerts_updated) == (0, 1)
    after = await the_alert(stack)  # still exactly one alert
    assert after["count"] == 60 > before["count"]
    assert set(after["evidence_event_ids"]) == {*first_ids, *more_ids}
    assert after["last_seen"] >= before["last_seen"]
    assert after["version"] == before.get("version", 0) + 1


async def test_a_weaker_rescore_never_lowers_severity_last_seen_or_evidence(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.1)  # HIGH
    ids = await attack(stack, offset=0, n=40)
    await stack.scorer.run(NOW)
    before = await the_alert(stack)
    assert before["severity"] == "high"

    # Retention expires the newest events and the model scores the shrunken window lower.
    await stack.database[EVENTS].delete_many({"_id": {"$in": ids[-10:]}})
    pin_scores(monkeypatch, manifest.threshold + 0.01)  # LOW
    again = await stack.scorer.run(NOW + timedelta(minutes=1))

    after = await the_alert(stack)
    assert again.alerts_created == 0
    assert after["severity"] == "high"  # never downgraded
    assert after["last_seen"] == before["last_seen"]  # never moves backwards
    assert after["count"] == before["count"]
    assert set(after["evidence_event_ids"]) == set(before["evidence_event_ids"])


async def test_repeated_scoring_of_an_unchanged_window_changes_nothing(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.05)
    await attack(stack, offset=0, n=30)
    await stack.scorer.run(NOW)
    before = await the_alert(stack)
    for minutes in (1, 2, 3):
        summary = await stack.scorer.run(NOW + timedelta(minutes=minutes))
        assert (summary.alerts_created, summary.alerts_updated) == (0, 0)
        assert summary.alerts_unchanged == 1
    assert await the_alert(stack) == before  # including the version: nothing was written


async def test_the_ml_explanation_survives_a_merge_and_matches_the_escalated_score(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.01)
    await attack(stack, offset=0, n=30)
    await stack.scorer.run(NOW)
    first = await the_alert(stack)
    assert first["severity"] == "low"

    pin_scores(monkeypatch, manifest.threshold + 0.1)  # a stronger score, with new evidence
    await attack(stack, offset=60, n=30)
    summary = await stack.scorer.run(NOW + timedelta(minutes=1))
    assert summary.alerts_updated == 1
    alert = await the_alert(stack)

    assert alert["source"] == "ml"  # the ML subdocument and source survive
    assert alert["ml"]["model_version"] == manifest.version
    assert alert["ml"]["contributions"]
    assert alert["severity"] == "high"  # severity escalated with the score...
    # ...so the ML section an analyst reads must describe that same score, not the first one.
    assert float(alert["details"]["anomaly_score"]) == alert["ml"]["anomaly_score"]
    assert alert["ml"]["anomaly_score"] == pytest.approx(manifest.threshold + 0.1, abs=1e-3)


# ------------------------------------------------------------------- overlap and locking


class Gated:
    """Holds ``MlScoringService.run`` until released and counts how often it was entered."""

    def __init__(self, real: Any) -> None:
        self.real = real
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.calls = 0

    async def __call__(self, scorer: MlScoringService, now: datetime | None = None) -> Any:
        self.calls += 1
        self.entered.set()
        await self.release.wait()
        return await self.real(scorer, now)


async def test_an_overlapping_scoring_run_is_skipped_and_the_lock_is_released(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await register(stack, trained)
    gate = Gated(MlScoringService.run)
    monkeypatch.setattr(MlScoringService, "run", lambda self, now=None: gate(self, now))
    state = MlRuntimeState()

    first = asyncio.create_task(state.run_locked(stack.scorer))
    await asyncio.wait_for(gate.entered.wait(), GUARD)
    assert state.lock.locked()
    assert await state.run_locked(stack.scorer) is None  # the overlapping run does not start
    assert gate.calls == 1

    gate.release.set()
    summary = await first
    assert summary is not None
    assert state.last_run is summary
    assert not state.lock.locked()
    assert await state.run_locked(stack.scorer) is not None  # and a later run proceeds
    assert gate.calls == 2


async def test_cancelling_a_scoring_run_releases_the_lock(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await register(stack, trained)
    gate = Gated(MlScoringService.run)
    monkeypatch.setattr(MlScoringService, "run", lambda self, now=None: gate(self, now))
    state = MlRuntimeState()
    task = asyncio.create_task(state.run_locked(stack.scorer))
    await asyncio.wait_for(gate.entered.wait(), GUARD)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not state.lock.locked()
    assert state.last_run is None  # an interrupted run reports nothing, it does not fake a result


def admin() -> UserRecord:
    return UserRecord(
        id="507f1f77bcf86cd799439011",
        email="admin@example.com",
        username="admin",
        password_hash="x",
        role=Role.ADMIN,
        is_active=True,
        created_at=NOW,
    )


async def test_two_simultaneous_start_requests_start_one_run_and_refuse_the_other(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await register(stack, trained)
    gate = Gated(MlScoringService.run)
    monkeypatch.setattr(MlScoringService, "run", lambda self, now=None: gate(self, now))
    state = MlRuntimeState()
    service = MlService(
        stack.settings,
        stack.repo,
        stack.alerts,
        AuditService(AuditRepository(stack.database)),
        stack.scorer,
        state,
    )
    ctx = ActionContext(actor=admin())

    results = await asyncio.gather(
        service.start_run(ctx), service.start_run(ctx), return_exceptions=True
    )  # two admins press "run" at the same moment
    await asyncio.wait_for(gate.entered.wait(), GUARD)
    gate.release.set()
    await asyncio.gather(*state.tasks)

    refused = [r for r in results if isinstance(r, ConflictError)]
    accepted = [r for r in results if r is None]
    audits = await stack.database["audit_logs"].count_documents({"action": "ml.run"})
    assert gate.calls == 1  # exactly one run happened
    assert len(accepted) == 1  # one 202...
    assert len(refused) == 1  # ...and one 409, not two 202s
    assert audits == 1  # one audited start for one run


# ------------------------------------------------------------- failure, errors, recovery


async def test_a_database_failure_during_scoring_is_reported_releases_the_lock_and_recovers(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.05)
    await attack(stack, offset=0, n=30)
    real_scan = EventsRepository.scan
    failing = {"on": True}

    async def scan(self: EventsRepository, **kwargs: Any) -> Any:
        if failing["on"]:
            raise AutoReconnect("simulated: connection lost")
        return await real_scan(self, **kwargs)

    monkeypatch.setattr(EventsRepository, "scan", scan)
    real_run = MlScoringService.run
    monkeypatch.setattr(MlScoringService, "run", lambda self, now=None: real_run(self, NOW))
    state = MlRuntimeState()

    with capture_logs() as logs:
        failed = await state.run_locked(stack.scorer)  # never raises
    assert failed is not None
    assert failed.status == "error"  # reported, not a normal-looking "ok"
    assert failed.alerts_created == 0
    assert state.last_run is failed
    assert any(e["event"] == "ml.run_failed" and e["log_level"] == "error" for e in logs)
    assert not state.lock.locked()
    assert await ml_alerts(stack) == []

    failing["on"] = False  # the database is back
    recovered = await state.run_locked(stack.scorer)
    assert recovered is not None
    assert (recovered.status, recovered.alerts_created) == ("ok", 1)
    assert len(await ml_alerts(stack)) == 1


async def test_a_persist_failure_is_counted_and_recovery_creates_exactly_the_lost_alert(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.05)
    await attack(stack, offset=0, n=30, ip="203.0.113.21")
    await attack(stack, offset=0, n=30, ip="203.0.113.22")
    real = AlertsRepository.insert
    calls = {"n": 0}

    async def insert(self: AlertsRepository, alert: dict[str, Any]) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise AutoReconnect("simulated: connection lost mid-write")
        return await real(self, alert)

    monkeypatch.setattr(AlertsRepository, "insert", insert)
    with capture_logs() as logs:
        partial = await stack.scorer.run(NOW)
    assert (partial.persist_errors, partial.alerts_created) == (1, 1)
    assert any(e["event"] == "ml.persist_failed" for e in logs)
    assert len(await ml_alerts(stack)) == 1

    monkeypatch.setattr(AlertsRepository, "insert", real)
    recovered = await stack.scorer.run(NOW + timedelta(minutes=1))
    assert (recovered.persist_errors, recovered.alerts_created) == (0, 1)
    assert recovered.alerts_unchanged == 1  # the survivor is recognised, not duplicated
    assert len(await ml_alerts(stack)) == 2


async def test_the_ml_run_log_reports_persist_errors(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.05)
    await attack(stack, offset=0, n=30)

    async def insert(self: AlertsRepository, alert: dict[str, Any]) -> Any:
        raise AutoReconnect("simulated")

    monkeypatch.setattr(AlertsRepository, "insert", insert)
    with capture_logs() as logs:
        summary = await stack.scorer.run(NOW)
    assert summary.persist_errors == 1
    [entry] = [e for e in logs if e["event"] == "ml.run"]
    assert entry["persist_errors"] == 1  # the one-line run record must not look clean


# --------------------------------------------------------- interaction with rule detection


async def test_a_blocked_ml_run_does_not_block_rule_detection(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await register(stack, trained)
    gate = Gated(MlScoringService.run)
    monkeypatch.setattr(MlScoringService, "run", lambda self, now=None: gate(self, now))
    now = datetime.now(UTC)
    await stack.database[EVENTS].insert_many(
        [event_doc(now - timedelta(seconds=120 - i * 4), ip="198.51.100.77") for i in range(25)]
    )
    state = MlRuntimeState()
    ml_task = asyncio.create_task(state.run_locked(stack.scorer))
    await asyncio.wait_for(gate.entered.wait(), GUARD)

    rules = await stack.detection.run()  # no shared lock: it runs while ML is in flight
    assert rules.alerts_created >= 1
    assert state.lock.locked()

    gate.release.set()
    await ml_task


async def test_rule_and_ml_alerts_coexist_independently_and_idempotently(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.05)
    await attack(stack, offset=0, n=30)  # an ML window (fixed historical time)
    now = datetime.now(UTC)
    await stack.database[EVENTS].insert_many(  # and a rule-triggering burst (real time)
        [event_doc(now - timedelta(seconds=120 - i * 4), ip="198.51.100.77") for i in range(25)]
    )

    rules, ml = await asyncio.gather(stack.detection.run(), stack.scorer.run(NOW))
    assert ml.status == "ok"
    assert rules.alerts_created >= 1
    assert rules.detection_errors == rules.rule_errors == 0
    rule_alerts = [a async for a in stack.database[ALERTS].find({"rule_key": {"$ne": ML_RULE_KEY}})]
    assert rule_alerts
    assert all(a.get("source", "rule") == "rule" for a in rule_alerts)
    assert len(await ml_alerts(stack)) == 1

    # Closing the ML alert leaves rule alerts alone, and neither side re-raises the other's.
    await stack.database[ALERTS].update_one(
        {"rule_key": ML_RULE_KEY}, {"$set": {"status": AlertStatus.RESOLVED.value}}
    )
    rule_count = await stack.database[ALERTS].count_documents({"rule_key": {"$ne": ML_RULE_KEY}})
    again_rules, again_ml = await asyncio.gather(stack.detection.run(), stack.scorer.run(NOW))
    assert again_rules.alerts_created == 0
    assert again_ml.alerts_created == 0
    assert again_ml.alerts_suppressed == 1  # the analyst's closure is respected
    assert (
        await stack.database[ALERTS].count_documents({"rule_key": {"$ne": ML_RULE_KEY}})
        == rule_count
    )


def test_run_summary_model_still_has_the_fields_reported_above() -> None:
    assert {"persist_errors", "alerts_suppressed", "status"} <= set(RunSummaryOut.model_fields)


# ------------------------------------------------------- explanation refresh (defect 1)


def _explanation(alert: dict[str, Any]) -> dict[str, Any]:
    keys = ("title", "description", "severity_reason", "details", "ml")
    return {k: alert[k] for k in keys}


async def test_a_stronger_rescore_refreshes_the_whole_explanation_as_one_unit(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.01)
    await attack(stack, offset=0, n=30)
    await stack.scorer.run(NOW)
    first = await the_alert(stack)

    pin_scores(monkeypatch, manifest.threshold + 0.1)
    await attack(stack, offset=60, n=30)
    await stack.scorer.run(NOW + timedelta(minutes=1))
    alert = await the_alert(stack)

    score = alert["ml"]["anomaly_score"]
    assert score == pytest.approx(manifest.threshold + 0.1, abs=1e-3)
    assert float(alert["details"]["anomaly_score"]) == score
    assert f"{score:.3f}" in alert["severity_reason"]
    assert alert["severity"] == "high"
    assert alert["ml"]["explanation"] in alert["description"]
    assert alert["ml"]["contributions"]
    assert alert["ml"]["window_start"] == first["ml"]["window_start"]  # same window
    assert alert["ml"]["model_version"] == manifest.version
    assert alert["source"] == "ml"


async def test_a_stronger_rescore_in_the_same_tier_still_refreshes_the_explanation(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.005)
    await attack(stack, offset=0, n=30)
    await stack.scorer.run(NOW)
    pin_scores(monkeypatch, manifest.threshold + 0.02)  # still LOW; no new events at all
    summary = await stack.scorer.run(NOW + timedelta(minutes=1))
    alert = await the_alert(stack)
    assert (summary.alerts_updated, alert["severity"]) == (1, "low")
    assert alert["ml"]["anomaly_score"] == pytest.approx(manifest.threshold + 0.02, abs=1e-3)
    assert float(alert["details"]["anomaly_score"]) == alert["ml"]["anomaly_score"]


async def test_a_weaker_rescore_with_more_evidence_never_overwrites_the_stronger_explanation(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.1)  # HIGH
    first_ids = await attack(stack, offset=0, n=30)
    await stack.scorer.run(NOW)
    before = await the_alert(stack)

    pin_scores(monkeypatch, manifest.threshold + 0.01)  # weaker...
    more_ids = await attack(stack, offset=60, n=30)  # ...but the window has more events
    summary = await stack.scorer.run(NOW + timedelta(minutes=1))
    after = await the_alert(stack)

    assert summary.alerts_updated == 1  # the new evidence is merged...
    assert after["count"] == 60
    assert set(after["evidence_event_ids"]) == {*first_ids, *more_ids}
    assert _explanation(after) == _explanation(before)  # ...the strong explanation is untouched
    assert after["severity"] == before["severity"] == "high"
    assert float(after["details"]["anomaly_score"]) == after["ml"]["anomaly_score"]


async def test_rule_alerts_merge_without_gaining_an_ml_section(stack: Stack) -> None:
    now = datetime.now(UTC)
    ip = "198.51.100.77"
    await stack.database[EVENTS].insert_many(
        [event_doc(now - timedelta(seconds=100 - i), ip=ip) for i in range(12)]
    )
    await stack.detection.run(now - timedelta(seconds=30))
    await stack.database[EVENTS].insert_many(
        [event_doc(now - timedelta(seconds=29 - i), ip=ip) for i in range(12)]
    )
    summary = await stack.detection.run(now)
    assert summary.alerts_updated >= 1
    alerts = [a async for a in stack.database[ALERTS].find({"rule_key": {"$ne": ML_RULE_KEY}})]
    assert alerts
    assert all("ml" not in a and a.get("source", "rule") == "rule" for a in alerts)


# ------------------------------------------------------------ run startup (defect 2)


def make_service(
    stack: Stack, state: MlRuntimeState, audit: AuditService | None = None
) -> MlService:
    return MlService(
        stack.settings,
        stack.repo,
        stack.alerts,
        audit or AuditService(AuditRepository(stack.database)),
        stack.scorer,
        state,
    )


def gate_runs(monkeypatch: pytest.MonkeyPatch) -> Gated:
    gate = Gated(MlScoringService.run)
    monkeypatch.setattr(MlScoringService, "run", lambda self, now=None: gate(self, now))
    return gate


async def ml_audits(stack: Stack) -> int:
    return await stack.database["audit_logs"].count_documents({"action": "ml.run"})


async def test_many_simultaneous_starts_accept_exactly_one_and_skip_none_silently(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await register(stack, trained)
    gate = gate_runs(monkeypatch)
    state = MlRuntimeState()
    service = make_service(stack, state)
    ctx = ActionContext(actor=admin())

    results = await asyncio.gather(
        *(service.start_run(ctx) for _ in range(5)), return_exceptions=True
    )
    await asyncio.wait_for(gate.entered.wait(), GUARD)
    gate.release.set()
    await asyncio.gather(*state.tasks)

    accepted = [r for r in results if r is None]
    refused = [r for r in results if isinstance(r, ConflictError)]
    assert len(accepted) == 1
    assert len(refused) == 4
    assert gate.calls == len(accepted)  # every accepted request ran; none was silently dropped
    assert await ml_audits(stack) == 1  # and only the accepted one was audited
    assert not state.busy
    assert state.last_run is not None


async def test_a_start_is_refused_while_starting_and_a_scheduled_tick_yields_to_it(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await register(stack, trained)
    gate = gate_runs(monkeypatch)
    state = MlRuntimeState()
    audit_gate = asyncio.Event()

    class SlowAudit(AuditService):
        async def record(self, *args: Any, **kwargs: Any) -> Any:
            await audit_gate.wait()  # the request is parked between check and task creation
            return await super().record(*args, **kwargs)

    service = make_service(stack, state, SlowAudit(AuditRepository(stack.database)))
    ctx = ActionContext(actor=admin())
    first = asyncio.create_task(service.start_run(ctx))
    while not state.starting:  # the request has reserved the run; it is awaiting its audit record
        await asyncio.sleep(0)
    assert not state.lock.locked()  # the lock is still free: this is exactly the old gap

    with pytest.raises(ConflictError):
        await service.start_run(ctx)
    assert await state.run_locked(stack.scorer) is None  # the interval loop yields to the start
    assert gate.calls == 0

    audit_gate.set()
    await first
    await asyncio.wait_for(gate.entered.wait(), GUARD)
    assert gate.calls == 1  # the accepted request ran
    gate.release.set()
    await asyncio.gather(*state.tasks)
    assert not state.busy


async def test_an_audit_failure_during_startup_clears_the_reservation(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await register(stack, trained)
    gate = gate_runs(monkeypatch)
    gate.release.set()
    state = MlRuntimeState()

    class BrokenAudit(AuditService):
        async def record(self, *args: Any, **kwargs: Any) -> Any:
            raise AutoReconnect("simulated: audit store down")

    ctx = ActionContext(actor=admin())
    with pytest.raises(AutoReconnect):
        await make_service(stack, state, BrokenAudit(AuditRepository(stack.database))).start_run(
            ctx
        )
    assert not state.starting
    assert not state.busy
    assert gate.calls == 0  # no run without its audit record (audit-before-run is preserved)

    await make_service(stack, state).start_run(ctx)  # a later request is accepted
    await asyncio.gather(*state.tasks)
    assert gate.calls == 1


async def test_a_task_creation_failure_clears_the_reservation_without_leaking_a_coroutine(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await register(stack, trained)
    gate = gate_runs(monkeypatch)
    gate.release.set()
    state = MlRuntimeState()
    service = make_service(stack, state)
    ctx = ActionContext(actor=admin())

    def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("cannot schedule")

    # Replace only this module's view of asyncio (the real module is shared with the test runner).
    fake = types.SimpleNamespace(create_task=broken, Lock=asyncio.Lock, Task=asyncio.Task)
    monkeypatch.setattr("app.modules.ml.service_status.asyncio", fake)
    with pytest.raises(RuntimeError, match="cannot schedule"):
        await service.start_run(ctx)  # a leaked coroutine would fail the suite (warnings=error)
    assert not state.busy
    assert state.tasks == set()

    monkeypatch.setattr("app.modules.ml.service_status.asyncio", asyncio)
    await service.start_run(ctx)
    await asyncio.gather(*state.tasks)
    assert gate.calls == 1


async def test_a_run_cancelled_before_it_starts_does_not_wedge_later_requests(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await register(stack, trained)
    gate = gate_runs(monkeypatch)
    gate.release.set()
    state = MlRuntimeState()
    service = make_service(stack, state)
    ctx = ActionContext(actor=admin())

    await service.start_run(ctx)
    [task] = state.tasks
    assert state.starting  # accepted, not yet running
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    await asyncio.sleep(0)  # let the done-callbacks run
    assert not state.busy

    await service.start_run(ctx)  # and a new request is accepted and runs
    await asyncio.gather(*state.tasks)
    assert gate.calls == 1


async def test_the_lock_is_released_after_a_started_run_completes(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await register(stack, trained)
    gate = gate_runs(monkeypatch)
    state = MlRuntimeState()
    service = make_service(stack, state)
    await service.start_run(ActionContext(actor=admin()))
    await asyncio.wait_for(gate.entered.wait(), GUARD)
    assert state.lock.locked()
    assert not state.starting  # ownership moved from the reservation to the lock
    with pytest.raises(ConflictError):
        await service.start_run(ActionContext(actor=admin()))
    gate.release.set()
    await asyncio.gather(*state.tasks)
    assert not state.busy
    assert state.last_run is not None
    assert gate.calls == 1


# ---------------------------------------------------------------- logging (defect 3)


async def test_the_ml_run_log_reports_zero_persist_errors_on_a_clean_run(
    stack: Stack, trained: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = await register(stack, trained)
    pin_scores(monkeypatch, manifest.threshold + 0.05)
    await attack(stack, offset=0, n=30)
    with capture_logs() as logs:
        summary = await stack.scorer.run(NOW)
    assert summary.alerts_created == 1
    [entry] = [e for e in logs if e["event"] == "ml.run"]
    assert entry["persist_errors"] == 0
    assert entry["created"] == 1
