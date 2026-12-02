"""Overlapping detection runs: two API requests, an API request during a scheduled run, and two
scheduled loops.

One ``asyncio.Lock`` (``app.state.detection_lock``) is shared by the API run endpoint and the
interval loop. It is **process-local**: it serialises runs inside one backend process only.
Across processes (several workers, or the CLI beside the API) correctness rests on the unique
alert fingerprint and the alert ``version`` compare-and-set, not on this lock.

Synchronisation uses events, never sleeps. Where a ``threading.Event`` or a timeout appears it
is a hang guard, not a timing assumption. The scheduler's own timer is replaced by a controlled
double so a tick happens exactly when the test says.
"""

import asyncio
import threading
import types
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pymongo.errors import AutoReconnect

from app.core.config import Settings
from app.main import create_app
from app.modules.detection import runner
from app.modules.detection.runner import run_periodically
from app.modules.detection.schemas import RunSummary
from app.modules.detection.service import DetectionService, RulesService
from tests.integration.helpers import API, Seeder, bearer

pytestmark = pytest.mark.mongo

GUARD = 30  # seconds; only ever the upper bound of a wait that should end immediately


def empty_summary(**kw: int) -> RunSummary:
    return RunSummary(
        rules_evaluated=0,
        rule_errors=kw.get("rule_errors", 0),
        rules_skipped_incomplete_history=0,
        detection_errors=kw.get("detection_errors", 0),
        events_evaluated=0,
        events_skipped_malformed=0,
        scans_truncated=0,
        detections=0,
        alerts_created=0,
        alerts_updated=0,
        alerts_unchanged=0,
        alerts_suppressed=0,
    )


class Gate:
    """Makes the first ``DetectionService.run`` block until released, and counts every call."""

    def __init__(self, real_run: Any) -> None:
        self.real_run = real_run
        self.entered = threading.Event()
        self.release = threading.Event()
        self.calls = 0
        self.gated_first = True

    async def __call__(self, service: DetectionService, now: Any = None) -> RunSummary:
        self.calls += 1
        if self.gated_first and self.calls == 1:
            self.entered.set()
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, self.release.wait, GUARD)
        summary: RunSummary = await self.real_run(service, now)
        return summary


@pytest.fixture
def gate(monkeypatch: pytest.MonkeyPatch) -> Iterator[Gate]:
    g = Gate(DetectionService.run)

    def run(self: DetectionService, now: Any = None) -> Any:
        return g(self, now)

    monkeypatch.setattr(DetectionService, "run", run)
    yield g
    g.release.set()  # a failing test must never leave a run blocked


def admin_headers(client: TestClient, mongo_uri: str, db_name: str) -> dict[str, str]:
    Seeder(mongo_uri, db_name).user("root", "admin")
    return bearer(client, "root")


def post_run(client: TestClient, headers: dict[str, str]) -> Any:
    return client.post(f"{API}/detection/run", headers=headers)


def in_thread(fn: Any, *args: Any) -> tuple[threading.Thread, list[Any]]:
    out: list[Any] = []
    thread = threading.Thread(target=lambda: out.append(fn(*args)), daemon=True)
    thread.start()
    return thread, out


class PublishSpy:
    def __init__(self, client: TestClient) -> None:
        self.published: list[tuple[Any, ...]] = []
        hub = client.app.state.realtime  # type: ignore[attr-defined]
        original = hub.publish

        def publish(*topics: Any) -> Any:
            self.published.append(topics)
            return original(*topics)

        hub.publish = publish


# ------------------------------------------------------------------------------- API / API


def test_a_competing_api_run_gets_409_and_starts_nothing(
    db_client: TestClient, mongo_uri: str, db_name: str, gate: Gate
) -> None:
    headers = admin_headers(db_client, mongo_uri, db_name)
    seed = Seeder(mongo_uri, db_name)
    spy = PublishSpy(db_client)

    first, first_out = in_thread(post_run, db_client, headers)
    assert gate.entered.wait(GUARD)  # the first run holds the lock, mid-run

    second = post_run(db_client, headers)
    assert second.status_code == 409
    assert second.headers["content-type"].startswith("application/problem+json")
    body = second.json()
    assert body["status"] == 409
    assert body["detail"] == "A detection run is already in progress."
    assert gate.calls == 1  # no second run was started
    assert seed.audit(action="detection.run") == []  # the first has not finished; 409 left none
    assert spy.published == []  # nothing succeeded yet, so nothing is announced

    gate.release.set()
    first.join(GUARD)
    assert first_out[0].status_code == 200
    assert gate.calls == 1
    assert [r["outcome"] for r in seed.audit(action="detection.run")] == ["success"]  # one only
    assert len(spy.published) == 1  # the run that completed was announced; the 409 was not

    third = post_run(db_client, headers)  # the lock was released: a new run succeeds
    assert third.status_code == 200
    assert gate.calls == 2
    assert [r["outcome"] for r in seed.audit(action="detection.run")] == ["success"] * 2


def test_a_rejected_overlap_is_neither_audited_nor_announced(
    db_client: TestClient, mongo_uri: str, db_name: str, gate: Gate
) -> None:
    headers = admin_headers(db_client, mongo_uri, db_name)
    seed = Seeder(mongo_uri, db_name)
    spy = PublishSpy(db_client)
    first, _ = in_thread(post_run, db_client, headers)
    assert gate.entered.wait(GUARD)
    for _ in range(3):
        assert post_run(db_client, headers).status_code == 409
    assert gate.calls == 1
    assert seed.audit(action="detection.run") == []
    assert spy.published == []
    gate.release.set()
    first.join(GUARD)


def test_the_lock_is_released_after_a_non_database_exception(
    db_client: TestClient, mongo_uri: str, db_name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers = admin_headers(db_client, mongo_uri, db_name)
    real = RulesService.effective
    fail = {"on": True}

    async def effective(self: RulesService) -> Any:
        if fail["on"]:
            msg = "simulated configuration failure"
            raise RuntimeError(msg)
        return await real(self)

    monkeypatch.setattr(RulesService, "effective", effective)
    assert post_run(db_client, headers).status_code == 500
    fail["on"] = False
    assert post_run(db_client, headers).status_code == 200  # not 409: the lock was released


def test_the_lock_is_released_after_a_database_exception(
    db_client: TestClient, mongo_uri: str, db_name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers = admin_headers(db_client, mongo_uri, db_name)
    real = RulesService.effective
    fail = {"on": True}

    async def effective(self: RulesService) -> Any:
        if fail["on"]:
            raise AutoReconnect("simulated")
        return await real(self)

    monkeypatch.setattr(RulesService, "effective", effective)
    assert post_run(db_client, headers).status_code == 503
    fail["on"] = False
    assert post_run(db_client, headers).status_code == 200


def test_the_lock_is_released_after_a_partial_failure(
    db_client: TestClient, mongo_uri: str, db_name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers = admin_headers(db_client, mongo_uri, db_name)
    real = DetectionService.run

    async def partial(self: DetectionService, now: Any = None) -> RunSummary:
        await real(self, now)
        return empty_summary(detection_errors=1)

    monkeypatch.setattr(DetectionService, "run", partial)
    first = post_run(db_client, headers)
    assert first.status_code == 200
    assert first.json()["detection_errors"] == 1
    assert post_run(db_client, headers).status_code == 200  # not 409


# ------------------------------------------------------------------------ API / interval


@pytest.fixture
def one_tick_scheduler(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace the interval timer: the first sleep returns at once, every later one never does.

    The real ``run_periodically`` loop, lock check and error handling still run; only *when* a
    tick fires is controlled.
    """
    ticks = {"n": 0}
    forever = asyncio.Event  # created lazily, inside the app's loop

    async def sleep(_seconds: float) -> None:
        ticks["n"] += 1
        if ticks["n"] == 1:
            await asyncio.sleep(0)
            return
        await forever().wait()

    fake = types.SimpleNamespace(
        sleep=sleep, Lock=asyncio.Lock, CancelledError=asyncio.CancelledError
    )
    monkeypatch.setattr(runner, "asyncio", fake)


@pytest.fixture
def interval_client(
    db_settings: Settings, one_tick_scheduler: None, gate: Gate
) -> Iterator[TestClient]:
    """An app whose scheduler is already the controlled double and whose runs are gated."""
    settings = db_settings.model_copy(update={"detection_interval_seconds": 60})
    with TestClient(create_app(settings), raise_server_exceptions=False) as client:
        yield client


def test_an_api_run_during_an_interval_run_gets_409_then_succeeds(
    interval_client: TestClient, mongo_uri: str, db_name: str, gate: Gate
) -> None:
    headers = admin_headers(interval_client, mongo_uri, db_name)
    assert gate.entered.wait(GUARD)  # the scheduled run is in flight and holds the lock

    blocked = post_run(interval_client, headers)
    assert blocked.status_code == 409
    assert gate.calls == 1  # the API did not start a second run

    gate.release.set()
    # The interval run finishes and frees the lock; retrying immediately (no waiting) must then
    # get through. A 409 here only means the interval run has not released the lock yet.
    for _ in range(10_000):
        if post_run(interval_client, headers).status_code == 200:
            break
    else:  # pragma: no cover
        pytest.fail("the lock was never released after the interval run")
    assert gate.calls == 2


# -------------------------------------------------------------------- interval / interval


class Probe:
    """A service double that records how many runs are inside ``run`` at once."""

    def __init__(self, total: int) -> None:
        self.inside = 0
        self.max_inside = 0
        self.completed = 0
        self.total = total
        self.done = asyncio.Event()

    async def run(self) -> RunSummary:
        self.inside += 1
        self.max_inside = max(self.max_inside, self.inside)
        await asyncio.sleep(0)  # yield: give the other loop every chance to overlap
        await asyncio.sleep(0)
        self.inside -= 1
        self.completed += 1
        if self.completed >= self.total:
            self.done.set()
        return empty_summary()


@pytest.mark.anyio
async def test_two_interval_loops_sharing_the_lock_never_overlap() -> None:
    probe = Probe(total=6)
    lock = asyncio.Lock()
    tasks = [
        asyncio.create_task(run_periodically(probe, 0, lock))  # type: ignore[arg-type]
        for _ in range(2)
    ]
    await asyncio.wait_for(probe.done.wait(), GUARD)
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    assert probe.max_inside == 1
    assert not lock.locked()


@pytest.mark.anyio
async def test_an_interval_tick_is_skipped_while_the_lock_is_held_then_runs() -> None:
    probe = Probe(total=1)
    lock = asyncio.Lock()
    await lock.acquire()  # an API run is in flight
    task = asyncio.create_task(run_periodically(probe, 0, lock))  # type: ignore[arg-type]
    for _ in range(50):  # many ticks pass while the lock is held
        await asyncio.sleep(0)
    assert probe.completed == 0
    assert probe.max_inside == 0  # never started a second run
    lock.release()
    await asyncio.wait_for(probe.done.wait(), GUARD)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert not lock.locked()


# ------------------------------------------------------------------------- cancellation


class Blocking:
    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.calls = 0

    async def run(self) -> RunSummary:
        self.calls += 1
        self.entered.set()
        await asyncio.Event().wait()  # until cancelled
        raise AssertionError("unreachable")  # pragma: no cover


@pytest.mark.anyio
async def test_cancelling_a_run_in_flight_releases_the_lock_and_later_runs_work() -> None:
    blocking = Blocking()
    lock = asyncio.Lock()
    task = asyncio.create_task(run_periodically(blocking, 0, lock))  # type: ignore[arg-type]
    await asyncio.wait_for(blocking.entered.wait(), GUARD)
    assert lock.locked()

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not lock.locked()  # interruption did not leave the lock held

    probe = Probe(total=1)  # and a new loop can run straight away
    again = asyncio.create_task(run_periodically(probe, 0, lock))  # type: ignore[arg-type]
    await asyncio.wait_for(probe.done.wait(), GUARD)
    again.cancel()
    await asyncio.gather(again, return_exceptions=True)
