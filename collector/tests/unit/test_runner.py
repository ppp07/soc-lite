"""The runner's lifecycle, in-process: startup checks, wiring, shutdown, halts, failures."""

import json
import logging
import os
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from soc_collector.config import Config
from soc_collector.errors import LockHeldError, StateError
from soc_collector.mapping import EventMapper
from soc_collector.metrics import Counter, Metrics
from soc_collector.pipeline import Pipeline, PipelineState
from soc_collector.runner import ExitCode, build_pipeline, run_collector
from soc_collector.sender import FailureKind, TransportError
from soc_collector.state import CheckpointStore
from tests.conftest import FAKE_KEY
from tests.delivery_support import FakeServer, log_line, reply, result_body
from tests.loopback import HOST_IP, make_config, wait_until

MARKER = "zq9secretmarker"


def lines(count: int, start: int = 0) -> list[str]:
    return [log_line(i) for i in range(start, start + count)]


def line_end(written: list[str], count: int) -> int:
    return sum(len(x.encode()) + 1 for x in written[:count])


def write_log(config: Config, *text: str) -> None:
    path = Path(str(config.sources[0].path))
    with path.open("a") as handle:
        handle.write("".join(t + "\n" for t in text))


def first_poll_saw_a_missing_source(config: Config) -> bool:
    """True once the first poll has run and reported the absent log as a source problem.

    The status file exists before the first poll, and a file created before that poll is attached at its
    end (no checkpoint, ``from_start = false``) so its first lines would be skipped. The status file's
    ``source_problems`` entry is written when the poll notices the file is missing.
    """
    try:
        document = json.loads((Path(config.state_dir) / "delivery_status.json").read_text())
    except (OSError, ValueError):
        return False
    return bool(document.get("source_problems"))


def checkpoint(config: Config) -> int:
    store = CheckpointStore.open(Path(config.state_dir), [s.path for s in config.sources])
    try:
        state = store.get(config.sources[0].path)
        return state.offset if state else 0
    finally:
        store.close()


def try_status(config: Config) -> dict[str, Any]:
    try:
        return status_of(config)
    except (OSError, ValueError):
        return {}


def status_of(config: Config) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(
        (Path(config.state_dir) / "delivery_status.json").read_text()
    )
    return document


def lock_is_free(config: Config) -> bool:
    try:
        CheckpointStore.open(Path(config.state_dir), []).close()
    except StateError:
        return False
    return True


@dataclass
class Running:
    config: Config
    server: FakeServer
    stop: threading.Event = field(default_factory=threading.Event)
    code: int | None = None
    thread: threading.Thread | None = None

    def start(self) -> None:
        def work() -> None:
            self.code = run_collector(self.config, stop=self.stop, transport=self.server)

        self.thread = threading.Thread(target=work, daemon=True)
        self.thread.start()

    def finish(self, timeout: float = 10.0) -> int:
        assert self.thread is not None
        self.stop.set()
        self.thread.join(timeout)
        assert not self.thread.is_alive(), "the runner did not stop"
        assert self.code is not None
        return self.code


@contextmanager
def running(config: Config, server: FakeServer) -> Iterator[Running]:
    run = Running(config, server)
    run.start()
    try:
        yield run
    finally:
        run.stop.set()
        assert run.thread is not None
        run.thread.join(10)


def run_to_completion(config: Config, server: FakeServer | None = None) -> tuple[int, FakeServer]:
    """Run synchronously; the runner exits by itself (halt, startup failure) or the stop is
    already set."""
    server = server or FakeServer()
    stop = threading.Event()
    return run_collector(config, stop=stop, transport=server), server


# --- startup failures ----------------------------------------------------------------------------


def test_second_instance_is_rejected_and_the_first_lock_survives(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    holder = CheckpointStore.open(Path(config.state_dir), [])
    try:
        code, server = run_to_completion(config)
        assert code == ExitCode.LOCKED
        assert int(ExitCode.LOCKED) == 4
        assert server.requests == []
        with pytest.raises(LockHeldError):  # still held by the first instance
            CheckpointStore.open(Path(config.state_dir), [])
    finally:
        holder.close()
    assert lock_is_free(config)


def _unsafe_permissions(state: Path) -> None:
    state.mkdir()
    state.chmod(0o777)


def _symlinked(state: Path) -> None:
    target = state.parent / "elsewhere"
    target.mkdir()
    state.symlink_to(target)


def _newer_checkpoint(state: Path) -> None:
    state.mkdir(mode=0o700)
    checkpoint_file = state / "checkpoint.json"
    checkpoint_file.write_text('{"version": 99, "sources": {}}')
    checkpoint_file.chmod(0o600)


@pytest.mark.parametrize(
    "prepare",
    [_unsafe_permissions, _symlinked, _newer_checkpoint],
    ids=["perms", "symlink", "newer"],
)
def test_an_unsafe_state_directory_is_a_startup_failure(
    tmp_path: Path, prepare: Callable[[Path], None]
) -> None:
    config = make_config(tmp_path)
    prepare(Path(config.state_dir))
    code, server = run_to_completion(config)
    assert code == ExitCode.STARTUP
    assert int(ExitCode.STARTUP) == 3
    assert server.requests == []


def test_only_unusable_existing_sources_fail_startup(tmp_path: Path) -> None:
    (tmp_path / "logs").mkdir()
    (tmp_path / "real.log").write_text("x\n")
    (tmp_path / "logs" / "auth.log").symlink_to(tmp_path / "real.log")  # a symlink: refused
    config = make_config(tmp_path)
    code, server = run_to_completion(config)
    assert code == ExitCode.STARTUP
    assert server.requests == []
    assert lock_is_free(config)  # the lock was released on the failure path


def test_a_directory_as_the_only_source_fails_startup(tmp_path: Path) -> None:
    (tmp_path / "logs" / "auth.log").mkdir(parents=True)
    code, _ = run_to_completion(make_config(tmp_path))
    assert code == ExitCode.STARTUP


def test_all_sources_missing_is_allowed_and_they_are_monitored(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    server = FakeServer()
    with running(config, server) as run:
        assert wait_until(lambda: first_poll_saw_a_missing_source(config))
        assert run.thread is not None
        assert run.thread.is_alive()  # started despite the missing file
        write_log(config, *lines(4))  # the file appears later
        assert wait_until(lambda: len(server.stored) == 4)
        assert run.finish() == ExitCode.OK


def test_a_usable_source_beside_an_unsafe_one_starts_and_reports_the_problem(
    tmp_path: Path,
) -> None:
    (tmp_path / "logs").mkdir()
    (tmp_path / "other.log").mkdir()  # exists but is not a regular file
    config = make_config(
        tmp_path,
        options={"from_start": True, "batch_size": 10},
        sources=[
            {"path": str(tmp_path / "logs" / "auth.log"), "timestamp_timezone": "UTC"},
            {"path": str(tmp_path / "other.log"), "timestamp_timezone": "UTC"},
        ],
    )
    write_log(config, *lines(3))
    server = FakeServer()
    with running(config, server) as run:
        assert wait_until(lambda: len(server.stored) == 3)
        assert wait_until(lambda: bool(try_status(config).get("source_problems")))
        problems = status_of(config)["source_problems"]
        assert problems[0]["problems"] == ["source_not_regular"]
        assert run.finish() == ExitCode.OK


# --- successful run and lifecycle -----------------------------------------------------------------


def test_run_delivers_commits_and_reports_a_clean_lifecycle(tmp_path: Path) -> None:
    config = make_config(tmp_path, options={"from_start": True, "batch_size": 10})
    written = lines(25)
    write_log(config, *written)
    server = FakeServer()
    with running(config, server) as run:
        assert wait_until(lambda: len(server.stored) == 25)
        assert wait_until(lambda: checkpoint_in_status(config) == "running")
        live = status_of(config)
        assert live["process"]["pid"] == os.getpid()
        assert live["process"]["lifecycle"] == "running"
        assert live["counters_scope"] == "this_process_only"
        assert not lock_is_free(config)  # held while running
        assert run.finish() == 0
    final = status_of(config)
    assert final["process"]["lifecycle"] == "stopped"
    assert final["process"]["exit_reason"] == "requested"
    assert final["process"]["exit_code"] == 0
    assert checkpoint(config) == line_end(written, 25)
    assert lock_is_free(config)


def checkpoint_in_status(config: Config) -> str | None:
    try:
        return str(status_of(config)["process"]["lifecycle"])
    except (OSError, KeyError, ValueError):
        return None


def test_a_stop_requested_before_start_exits_cleanly_without_reading(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    write_log(config, *lines(5))
    server = FakeServer()
    stop = threading.Event()
    stop.set()
    assert run_collector(config, stop=stop, transport=server) == 0
    assert server.requests == []
    assert checkpoint(config) == 0
    assert lock_is_free(config)


# --- wiring ------------------------------------------------------------------------------------------


def build(config: Config, server: FakeServer) -> tuple[Pipeline, CheckpointStore]:
    store = CheckpointStore.open(Path(config.state_dir), [s.path for s in config.sources])
    built = build_pipeline(config, store, stop=threading.Event(), transport=server)
    return built.pipeline, store


def test_wiring_applies_the_source_timezone_and_host_identity(tmp_path: Path) -> None:
    config = make_config(
        tmp_path,
        options={"from_start": True, "batch_size": 10},
        sources=[
            {"path": str(tmp_path / "logs" / "auth.log"), "timestamp_timezone": "Europe/Berlin"}
        ],
    )
    write_log(
        config, "Dec  3 19:00:00 host sshd[5]: Failed password for root from 192.0.2.1 port 22 ssh2"
    )
    server = FakeServer()
    pipeline, store = build(config, server)
    try:
        pipeline.step()
        event = server.requests[0].events[0]
        assert event["timestamp"].endswith("T18:00:00+00:00")  # Berlin winter time -> UTC
        assert event["fingerprint"].startswith(f"lc1:{store.host_id}:")
        assert event["destination_ip"] == HOST_IP
    finally:
        store.close()


@pytest.mark.parametrize("keep_args", [False, True])
def test_wiring_passes_sudo_log_args(tmp_path: Path, keep_args: bool) -> None:
    config = make_config(
        tmp_path, options={"sudo_log_args": keep_args, "batch_size": 10, "from_start": True}
    )
    write_log(
        config,
        "2026-12-03T19:00:00+00:00 host sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; "
        "USER=root ; COMMAND=/usr/bin/ls -la /tmp",
    )
    server = FakeServer()
    pipeline, store = build(config, server)
    try:
        pipeline.step()
        command = server.requests[0].events[0]["metadata"]["command"]
        assert (command == "/usr/bin/ls -la /tmp") is keep_args
        assert command.startswith("/usr/bin/ls")
    finally:
        store.close()


def test_wiring_passes_batch_size_and_from_start(tmp_path: Path) -> None:
    config = make_config(tmp_path, options={"batch_size": 7, "from_start": True})
    write_log(config, *lines(20))  # present before the first run: from_start reads them
    server = FakeServer()
    pipeline, store = build(config, server)
    try:
        pipeline.step()
        assert [len(r.events) for r in server.requests] == [7, 7, 6]
    finally:
        store.close()


def test_wiring_without_from_start_skips_existing_content(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    write_log(config, *lines(20))
    server = FakeServer()
    pipeline, store = build(config, server)
    try:
        pipeline.step()
        assert server.requests == []  # started at the end of the file
    finally:
        store.close()


def test_wiring_honours_the_retry_after_cap_and_retry_settings(tmp_path: Path) -> None:
    config = make_config(
        tmp_path,
        retry={"max_retry_after_seconds": 30, "base_delay_seconds": 1, "max_delay_seconds": 5},
        options={"from_start": True, "batch_size": 10},
    )
    write_log(config, *lines(3))
    server = FakeServer()
    server.script = [reply(429, {}, Retry_After="100000")]
    pipeline, store = build(config, server)
    try:
        report = pipeline.step()
        assert report.wait_seconds <= 30
        assert 29 < report.wait_seconds <= 30  # capped by the configured value, not the default
    finally:
        store.close()


def test_wiring_passes_mapper_settings(tmp_path: Path) -> None:
    config = make_config(tmp_path, options={"from_start": True, "emit_preauth_close": True})
    write_log(
        config,
        "2026-12-03T19:00:00+00:00 host sshd[5]: Connection closed by authenticating user "
        "root 192.0.2.1 port 22 [preauth]",
    )
    server = FakeServer()
    pipeline, store = build(config, server)
    try:
        pipeline.step()
        assert server.requests, "emit_preauth_close=true must reach the mapper"
    finally:
        store.close()


# --- shutdown ---------------------------------------------------------------------------------------------


def test_shutdown_between_batches_commits_only_what_was_confirmed(tmp_path: Path) -> None:
    config = make_config(tmp_path, options={"from_start": True, "batch_size": 10})
    written = lines(50)
    write_log(config, *written)
    server = FakeServer()
    stop = threading.Event()

    def stop_during_second(srv: FakeServer, events: list[dict[str, Any]]) -> Any:
        stop.set()  # a signal arrives while batch 2 is in flight
        accepted, duplicates = srv.store(events)
        return reply(201, result_body(accepted, duplicates))

    server.script = [
        lambda srv, ev: reply(201, result_body(*srv.store(ev))),
        stop_during_second,
    ]
    code = run_collector(config, stop=stop, transport=server)
    assert code == 0
    assert len(server.requests) == 2  # no third batch was started
    assert checkpoint(config) == line_end(written, 20)  # batch 2 was confirmed, so committed
    assert len(server.stored) == 20
    assert lock_is_free(config)


def test_shutdown_during_retry_backoff_abandons_without_committing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    config = make_config(tmp_path, options={"from_start": True, "batch_size": 10})
    written = lines(10)
    write_log(config, *written)
    server = FakeServer()
    server.script = [TransportError(FailureKind.NETWORK)] * 100
    with running(config, server) as run:
        assert wait_until(lambda: len(server.requests) >= 1)
        assert run.finish(timeout=5) == 0  # prompt: the wait is interrupted by the stop
    assert checkpoint(config) == 0
    assert "unconfirmed event(s)" in caplog.text
    assert status_of(config)["process"]["lifecycle"] == "stopped"

    server2 = FakeServer()  # restart: the same events arrive again, same fingerprints
    first_attempt = [e["fingerprint"] for e in server.requests[0].events]
    with running(config, server2) as run2:
        assert wait_until(lambda: len(server2.stored) == 10)
        assert run2.finish() == 0
    assert list(server2.stored) == first_attempt
    assert checkpoint(config) == line_end(written, 10)


def test_shutdown_during_an_http_request_lets_a_confirmed_batch_commit(tmp_path: Path) -> None:
    config = make_config(tmp_path, options={"from_start": True, "batch_size": 10})
    written = lines(30)
    write_log(config, *written)
    server = FakeServer()
    arrived, release = threading.Event(), threading.Event()

    def slow(srv: FakeServer, events: list[dict[str, Any]]) -> Any:
        arrived.set()
        release.wait(10)
        accepted, duplicates = srv.store(events)
        return reply(201, result_body(accepted, duplicates))

    server.script = [slow]
    with running(config, server) as run:
        assert arrived.wait(5)
        run.stop.set()  # SIGTERM while the request is in flight
        assert run.thread is not None
        run.thread.join(0.3)
        assert run.thread.is_alive()  # it waits for the answer rather than abandoning it
        release.set()
        assert run.finish() == 0
    assert len(server.requests) == 1  # nothing further was started
    assert checkpoint(config) == line_end(written, 10)  # the confirmed batch is committed
    assert lock_is_free(config)


# --- halts and failures ---------------------------------------------------------------------------------------


def test_a_permanent_halt_exits_with_5_and_leaves_the_checkpoint(tmp_path: Path) -> None:
    config = make_config(tmp_path, options={"from_start": True, "batch_size": 10})
    write_log(config, *lines(5))
    server = FakeServer()
    server.script = [reply(401, {"detail": "no"})]
    code, _ = run_to_completion(config, server)
    assert code == ExitCode.HALTED
    assert int(ExitCode.HALTED) == 5
    assert checkpoint(config) == 0
    status = status_of(config)
    assert status["state"] == "halted"
    assert status["halt_reason"] == "auth_rejected"
    assert status["process"]["lifecycle"] == "halted"
    assert status["process"]["exit_code"] == 5
    assert status["operator_action"]
    assert lock_is_free(config)


def poison(real: Callable[..., Any], user: str) -> Callable[..., Any]:
    def mapper(self: EventMapper, record: Any, *, line: str, origin: Any) -> Any:
        if record.username == user:
            msg = f"cannot map {line}"  # a message that quotes log content, on purpose
            raise ValueError(msg)
        return real(self, record, line=line, origin=origin)

    return mapper


def test_a_mapper_exception_halts_without_skipping_or_committing_the_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    config = make_config(tmp_path, options={"from_start": True, "batch_size": 10})
    written = [*lines(5), log_line(5, user=MARKER), *lines(3, start=6)]
    write_log(config, *written)
    monkeypatch.setattr(EventMapper, "map", poison(EventMapper.map, MARKER))
    server = FakeServer()
    code, _ = run_to_completion(config, server)
    assert code == ExitCode.HALTED
    assert len(server.stored) == 5  # everything before the bad line was delivered
    assert checkpoint(config) == line_end(written, 5)  # and committed; the bad line was not
    status = status_of(config)
    assert status["halt_reason"] == "mapper_error"
    assert "ValueError" in caplog.text  # the type is logged...
    dump = caplog.text + json.dumps(status)
    assert MARKER not in dump  # ...never the message, which quoted the log line
    assert "Failed password" not in dump

    monkeypatch.undo()  # the "upgrade": the line can now be mapped; nothing was lost
    server2 = FakeServer()
    with running(config, server2) as run:
        assert wait_until(lambda: len(server2.stored) == 4)
        assert run.finish() == 0
    assert checkpoint(config) == line_end(written, 9)


def test_a_mapper_exception_on_the_first_line_sends_and_commits_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = make_config(tmp_path, options={"from_start": True, "batch_size": 10})
    write_log(config, log_line(0, user=MARKER), *lines(3, start=1))
    monkeypatch.setattr(EventMapper, "map", poison(EventMapper.map, MARKER))
    code, server = run_to_completion(config)
    assert code == ExitCode.HALTED
    assert server.requests == []
    assert checkpoint(config) == 0


def test_lines_handled_before_a_mapper_failure_are_committed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = make_config(tmp_path, options={"from_start": True, "batch_size": 10})
    cron = "2026-12-03T19:00:00+00:00 host cron[1]: (root) CMD (run-parts /etc/cron.hourly)"
    written = [cron, cron, log_line(2, user=MARKER)]
    write_log(config, *written)
    monkeypatch.setattr(EventMapper, "map", poison(EventMapper.map, MARKER))
    code, server = run_to_completion(config)
    assert code == ExitCode.HALTED
    assert server.requests == []
    assert checkpoint(config) == line_end(written, 2)  # the two ignorable lines, not the bad one


def test_an_unexpected_failure_exits_70_cleans_up_and_hides_the_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    def explode(self: Pipeline) -> Any:
        msg = f"boom {MARKER} {FAKE_KEY}"
        raise RuntimeError(msg)

    monkeypatch.setattr(Pipeline, "step", explode)
    config = make_config(tmp_path)
    code, _ = run_to_completion(config)
    assert code == ExitCode.RUNTIME
    assert int(ExitCode.RUNTIME) == 70
    assert "RuntimeError (message omitted)" in caplog.text
    assert MARKER not in caplog.text
    assert FAKE_KEY not in caplog.text
    assert lock_is_free(config)
    status = status_of(config)
    assert status["process"]["lifecycle"] == "failed"
    assert status["process"]["exit_code"] == 70
    assert MARKER not in json.dumps(status)


# --- source problems and recovery --------------------------------------------------------------------------------


def test_source_problems_and_recovery_are_visible(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    config = make_config(tmp_path)
    server = FakeServer()
    metrics = Metrics()
    store = CheckpointStore.open(Path(config.state_dir), [s.path for s in config.sources])
    pipeline = build_pipeline(
        config, store, stop=threading.Event(), transport=server, metrics=metrics
    ).pipeline
    try:
        pipeline.step()  # the log does not exist yet
        pipeline.publish(force=True)
        assert status_of(config)["source_problems"][0]["problems"] == ["source_missing"]
        assert status_of(config)["gauges"]["sources_with_problems"] == 1
        write_log(config, *lines(2))
        pipeline.step()  # it appears: recovered
        pipeline.publish(force=True)
        assert status_of(config)["source_problems"] == []
        assert pipeline.state is PipelineState.RUNNING
        assert "source recovered" in caplog.text
        assert metrics.value(Counter.SOURCE_RECOVERIES) == 1
    finally:
        store.close()
