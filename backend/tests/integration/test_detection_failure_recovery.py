"""Database failures during detection runs: what is persisted, what is reported, and recovery.

Failures are injected by patching repository methods (never by touching the MongoDB server), so
each scenario is deterministic. After every failure the same real database is used for a normal
run, which must converge to exactly the alerts a clean run would have produced.
"""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pymongo.errors import AutoReconnect, PyMongoError

from app.modules.detection.repository import AlertsRepository, RuleConfigRepository
from app.modules.detection.rules.auth_failures import RepeatedFailedLogin
from app.modules.detection.runner import run_periodically
from app.modules.detection.schemas import RunSummary
from app.modules.detection.service import DetectionService
from app.modules.events.repository import EventsRepository
from tests.integration import test_detection_persistence as base
from tests.integration.helpers import API
from tests.integration.test_detection_persistence import (
    NOW,
    Stack,
    add_events,
    burst,
    count_alerts,
    event_doc,
)

pytestmark = [pytest.mark.mongo, pytest.mark.anyio]

BOTH = {"auth.brute_force", "auth.repeated_failed_login"}

stack = base.stack  # reuse the real-stack fixture (real MongoDB, unique database per test)


async def alert_keys(s: Stack) -> list[str]:
    return sorted([str(d["rule_key"]) async for d in s.database["alerts"].find({})])


async def clean_alert_set(s: Stack) -> None:
    """After recovery: exactly one alert per rule, no duplicates, nothing lost."""
    assert await alert_keys(s) == sorted(BOTH)


class Flaky:
    """Fails the Nth call of a patched async method with a driver error, then behaves."""

    def __init__(self, original: Callable[..., Any], *, fail_on: set[int] | None = None) -> None:
        self.original = original
        self.fail_on = fail_on  # None = fail every call
        self.calls = 0

    def heal(self) -> None:
        self.fail_on = set()

    def __get__(self, obj: object, objtype: type | None = None) -> Callable[..., Any]:
        """Behave like a method when patched onto a class."""

        async def bound(*args: Any, **kwargs: Any) -> Any:
            self.calls += 1
            if self.fail_on is None or self.calls in self.fail_on:
                raise AutoReconnect("simulated: connection lost")
            return await self.original(obj, *args, **kwargs)

        return bound


# --------------------------------------------------------------------------- run-level failures


async def test_scan_failing_before_processing_raises_persists_nothing_and_recovers(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    await burst(stack, 25)
    flaky = Flaky(EventsRepository.scan, fail_on=None)
    monkeypatch.setattr(EventsRepository, "scan", flaky)

    with pytest.raises(PyMongoError):
        await stack.detection.run(NOW)  # never a normal-looking summary
    assert await count_alerts(stack) == 0

    flaky.heal()
    summary = await stack.detection.run(NOW)
    assert summary.alerts_created == 2
    assert summary.detection_errors == summary.rule_errors == 0
    await clean_alert_set(stack)


async def test_rule_configuration_failure_raises_and_recovers(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    await burst(stack, 25)
    flaky = Flaky(RuleConfigRepository.list_all, fail_on=None)
    monkeypatch.setattr(RuleConfigRepository, "list_all", flaky)

    with pytest.raises(PyMongoError):
        await stack.detection.run(NOW)
    assert await count_alerts(stack) == 0

    flaky.heal()
    assert (await stack.detection.run(NOW)).alerts_created == 2
    await clean_alert_set(stack)


async def test_failure_partway_keeps_persisted_alerts_valid_and_recovery_completes(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    await burst(stack, 25)  # authentication rules: one scan
    await add_events(  # a rule that scans separately (denied web requests from another host)
        stack,
        [
            event_doc(
                10 + i,
                ip="198.51.100.5",
                category="web",
                action="http_request",
                metadata={"status_code": 403},
            )
            for i in range(12)
        ],
    )
    expected = sorted([*BOTH, "access.repeated_denied"])
    real_insert, real_scan = AlertsRepository.insert, EventsRepository.scan
    state = {"persisted": 0, "failed": 0}

    async def insert(self: AlertsRepository, alert: dict[str, Any]) -> Any:
        result = await real_insert(self, alert)
        state["persisted"] += 1
        return result

    async def scan(self: EventsRepository, **kwargs: Any) -> Any:
        if state["persisted"] > 0 and not state["failed"]:
            state["failed"] = 1  # the database drops once some alerts are already stored
            raise AutoReconnect("simulated: connection lost")
        return await real_scan(self, **kwargs)

    monkeypatch.setattr(AlertsRepository, "insert", insert)
    monkeypatch.setattr(EventsRepository, "scan", scan)

    with pytest.raises(PyMongoError):
        await stack.detection.run(NOW)
    assert state["failed"] == 1
    partial = await alert_keys(stack)
    assert 0 < len(partial) < len(expected), f"expected a genuinely partial run, got {partial}"
    # What was persisted is complete and well formed, not half-written.
    for doc in [d async for d in stack.database["alerts"].find({})]:
        assert doc["status"] == "new"
        assert doc["count"] > 0  # type: ignore[operator]
        assert doc["evidence_event_ids"]
        assert doc["fingerprint"]

    summary = await stack.detection.run(NOW)  # database back: the same call, nothing special
    assert summary.alerts_created == len(expected) - len(partial)  # only the missing ones
    assert summary.alerts_unchanged >= len(partial)  # survivors recognised, not duplicated
    assert await alert_keys(stack) == expected
    again = await stack.detection.run(NOW)  # recovery is idempotent
    assert again.alerts_created == again.alerts_updated == 0
    assert await alert_keys(stack) == expected


async def test_persist_failure_for_one_detection_is_reported_and_the_rest_continue(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    await burst(stack, 25)
    original = AlertsRepository.insert

    async def insert(self: AlertsRepository, alert: dict[str, Any]) -> Any:
        if alert["rule_key"] == "auth.brute_force":
            raise AutoReconnect("simulated: connection lost mid-write")
        return await original(self, alert)

    monkeypatch.setattr(AlertsRepository, "insert", insert)
    summary = await stack.detection.run(NOW)

    assert summary.detection_errors == 1  # visible in the summary, not a silent success
    assert summary.alerts_created == 1
    assert await alert_keys(stack) == ["auth.repeated_failed_login"]

    monkeypatch.setattr(AlertsRepository, "insert", original)
    recovered = await stack.detection.run(NOW)
    assert recovered.detection_errors == 0
    assert recovered.alerts_created == 1  # exactly the one that was lost
    assert recovered.alerts_unchanged >= 1
    await clean_alert_set(stack)


async def test_a_failed_run_leaves_no_state_that_blocks_the_next_run(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Runs share no mutable state: repeated failures then success behave like a first run."""
    await burst(stack, 25)
    flaky = Flaky(EventsRepository.scan, fail_on=None)
    monkeypatch.setattr(EventsRepository, "scan", flaky)
    for _ in range(3):
        with pytest.raises(PyMongoError):
            await stack.detection.run(NOW)
    flaky.heal()
    assert (await stack.detection.run(NOW)).alerts_created == 2
    await clean_alert_set(stack)


# ---------------------------------------------------------------------------- interval loop


@dataclass
class Spy:
    """Wraps a real service; records each run's outcome and signals after ``stop_after`` runs."""

    service: DetectionService
    stop_after: int
    done: asyncio.Event = field(default_factory=asyncio.Event)
    outcomes: list[str] = field(default_factory=list)

    async def run(self) -> RunSummary:
        try:
            summary = await self.service.run(NOW)
        except Exception:
            self.outcomes.append("raised")
            raise
        finally:
            if len(self.outcomes) + 1 >= self.stop_after:
                self.done.set()
        self.outcomes.append("ok")
        return summary


async def test_interval_loop_survives_database_failure_and_recovers(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    await burst(stack, 25)
    flaky = Flaky(EventsRepository.scan, fail_on={1})  # the first scheduled run fails
    monkeypatch.setattr(EventsRepository, "scan", flaky)
    spy = Spy(stack.detection, stop_after=2)
    lock = asyncio.Lock()
    published: list[int] = []

    task = asyncio.create_task(
        run_periodically(spy, 0, lock, on_alerts=lambda: published.append(1))  # type: ignore[arg-type]
    )
    await asyncio.wait_for(spy.done.wait(), timeout=30)  # a hang guard, not a timing assumption
    while len(spy.outcomes) < 2:  # let the second run finish its bookkeeping
        await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert spy.outcomes[:2] == ["raised", "ok"]  # the loop kept going after the failure
    assert not lock.locked()  # the failed run did not leave the lock held
    assert published  # realtime is notified only by the run that actually created alerts
    await clean_alert_set(stack)


async def test_interval_loop_failure_does_not_publish_or_create_alerts(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    await burst(stack, 25)
    monkeypatch.setattr(EventsRepository, "scan", Flaky(EventsRepository.scan, fail_on=None))
    spy = Spy(stack.detection, stop_after=3)
    lock = asyncio.Lock()
    published: list[int] = []

    task = asyncio.create_task(
        run_periodically(spy, 0, lock, on_alerts=lambda: published.append(1))  # type: ignore[arg-type]
    )
    await asyncio.wait_for(spy.done.wait(), timeout=30)
    while len(spy.outcomes) < 3:
        await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert spy.outcomes[:3] == ["raised"] * 3  # repeated failures never end the loop
    assert not lock.locked()
    assert published == []
    assert await count_alerts(stack) == 0


# ------------------------------------------------------------------------------------ API


def test_api_run_during_database_failure_is_503_audited_and_the_next_run_works(
    db_client: TestClient,
    team: Any,
    seed: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    headers = team.tokens["admin"]
    flaky = Flaky(EventsRepository.scan, fail_on=None)
    monkeypatch.setattr(EventsRepository, "scan", flaky)

    failed = db_client.post(f"{API}/detection/run", headers=headers)
    assert failed.status_code == 503
    assert failed.headers["Retry-After"] == "5"
    assert "AutoReconnect" not in failed.text  # driver internals are not exposed
    [record] = seed.audit(action="detection.run")
    assert record["outcome"] == "failure"

    flaky.heal()
    ok = db_client.post(f"{API}/detection/run", headers=headers)
    assert ok.status_code == 200  # the lock was released by the failed run
    assert ok.json()["detection_errors"] == 0
    outcomes = sorted(a["outcome"] for a in seed.audit(action="detection.run"))
    assert outcomes == ["failure", "success"]


def test_api_run_with_a_failed_detection_is_not_audited_as_a_clean_success(
    db_client: TestClient, team: Any, seed: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from datetime import UTC, datetime, timedelta

    from tests.integration.helpers import create_api_key, ingest, make_event

    key = create_api_key(db_client, team.tokens["admin"])
    now = datetime.now(UTC)
    events = [
        make_event(
            timestamp=(now - timedelta(seconds=120 - i * 0.5)).isoformat(),
            source_ip="203.0.113.9",
            metadata={"username": "root"},
            fingerprint=f"p-{i}",
        )
        for i in range(25)
    ]
    assert ingest(db_client, key, events).status_code == 201
    real = AlertsRepository.insert

    async def insert(self: AlertsRepository, alert: dict[str, Any]) -> Any:
        if alert["rule_key"] == "auth.brute_force":
            raise AutoReconnect("simulated")
        return await real(self, alert)

    monkeypatch.setattr(AlertsRepository, "insert", insert)
    response = db_client.post(f"{API}/detection/run", headers=team.tokens["admin"])

    assert response.status_code == 200
    assert response.json()["detection_errors"] == 1  # the response is honest about it...
    [record] = seed.audit(action="detection.run")
    # ...so the audit trail must be too.
    assert record["outcome"] == "failure"
    assert record["details"]["detection_errors"] == 1


def _ingested_attack(db_client: TestClient, team: Any) -> None:
    from datetime import UTC, datetime, timedelta

    from tests.integration.helpers import create_api_key, ingest, make_event

    key = create_api_key(db_client, team.tokens["admin"])
    now = datetime.now(UTC)
    events = [
        make_event(
            timestamp=(now - timedelta(seconds=120 - i * 0.5)).isoformat(),
            source_ip="203.0.113.9",
            metadata={"username": "root"},
            fingerprint=f"a-{i}",
        )
        for i in range(25)
    ]
    assert ingest(db_client, key, events).status_code == 201


def test_api_clean_run_is_audited_as_success_with_unchanged_details(
    db_client: TestClient, team: Any, seed: Any
) -> None:
    _ingested_attack(db_client, team)
    assert db_client.post(f"{API}/detection/run", headers=team.tokens["admin"]).status_code == 200
    [record] = seed.audit(action="detection.run")
    assert record["outcome"] == "success"
    assert set(record["details"]) == {"alerts_created", "alerts_updated", "detections"}


def test_api_run_with_a_rule_error_is_audited_as_failure_and_keeps_created_counts(
    db_client: TestClient, team: Any, seed: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> None:
        msg = "simulated rule bug"
        raise RuntimeError(msg)

    _ingested_attack(db_client, team)
    monkeypatch.setattr(RepeatedFailedLogin, "evaluate", boom)
    response = db_client.post(f"{API}/detection/run", headers=team.tokens["admin"])

    assert response.status_code == 200
    [record] = seed.audit(action="detection.run")
    assert record["outcome"] == "failure"
    assert record["details"]["rule_errors"] == 1
    assert record["details"]["detection_errors"] == 0
    assert record["details"]["alerts_created"] == 1  # the partial result stays visible


async def test_run_log_reports_error_counts(stack: Stack, monkeypatch: pytest.MonkeyPatch) -> None:
    from structlog.testing import capture_logs

    await burst(stack, 25)
    real = AlertsRepository.insert

    async def insert(self: AlertsRepository, alert: dict[str, Any]) -> Any:
        if alert["rule_key"] == "auth.brute_force":
            raise AutoReconnect("simulated")
        return await real(self, alert)

    monkeypatch.setattr(AlertsRepository, "insert", insert)
    with capture_logs() as logs:
        await stack.detection.run(NOW)
    [entry] = [e for e in logs if e["event"] == "detection.run"]
    assert entry["detection_errors"] == 1
    assert entry["rule_errors"] == 0
    assert entry["created"] == 1


async def test_run_log_reports_zero_errors_on_a_clean_run(stack: Stack) -> None:
    from structlog.testing import capture_logs

    await burst(stack, 25)
    with capture_logs() as logs:
        await stack.detection.run(NOW)
    [entry] = [e for e in logs if e["event"] == "detection.run"]
    assert entry["detection_errors"] == entry["rule_errors"] == 0
