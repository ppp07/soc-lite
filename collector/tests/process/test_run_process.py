"""The collector as a real process: signals, exit codes, the lock, and recovery after SIGKILL.

Each test starts ``python -m soc_collector run`` in a temporary directory against a loopback
server on an ephemeral port. Nothing outside the temporary directory and the loopback interface
is touched (no Docker, no databases, no real credentials).
"""

import json
import os
import signal
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from soc_collector.state import CheckpointStore
from tests.conftest import FAKE_KEY
from tests.delivery_support import log_line
from tests.loopback import LoopbackIngest, source_attached, wait_until, write_toml

SRC = str(Path(__file__).resolve().parents[2] / "src")
MARKER = "zq9usermarker"


class Collector:
    def __init__(self, tmp_path: Path, url: str, *, key: str = FAKE_KEY) -> None:
        self.tmp = tmp_path
        self.config = tmp_path / "c.toml"
        write_toml(self.config, tmp_path, url)
        self.log = tmp_path / "logs" / "auth.log"
        self.state = tmp_path / "state"
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": SRC,
            "SOC_COLLECTOR_API_KEY": key,
        }
        self.procs: list[subprocess.Popen[str]] = []

    def start(self, *args: str) -> subprocess.Popen[str]:
        proc = subprocess.Popen(  # noqa: S603 - our own module, fixed arguments
            [sys.executable, "-m", "soc_collector", "run", "--config", str(self.config), *args],
            cwd=self.tmp,
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.procs.append(proc)
        return proc

    def command(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            [sys.executable, "-m", "soc_collector", *args],
            cwd=self.tmp,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def status(self) -> dict[str, Any]:
        try:
            return json.loads((self.state / "delivery_status.json").read_text())  # type: ignore[no-any-return]
        except (OSError, ValueError):
            return {}

    def lifecycle(self) -> str | None:
        lifecycle = self.status().get("process", {}).get("lifecycle")
        return str(lifecycle) if lifecycle is not None else None

    def wait_running(self) -> None:
        assert wait_until(lambda: self.lifecycle() == "running", 15), "did not start"
        # "running" is published before the first poll attaches to the log; lines appended before
        # the attach would be treated as old and skipped, so wait for the recorded start position.
        assert wait_until(lambda: source_attached(self.state, self.log), 15), "did not attach"

    def append(self, *lines: str) -> None:
        with self.log.open("a") as handle:
            handle.write("".join(line + "\n" for line in lines))

    def offset(self) -> int:
        store = CheckpointStore.open(self.state, [str(self.log)])
        try:
            state = store.get(str(self.log))
            return state.offset if state else 0
        finally:
            store.close()

    def kill_all(self) -> None:
        for proc in self.procs:
            if proc.poll() is None:
                proc.kill()
            proc.communicate()


@pytest.fixture
def make(tmp_path: Path) -> Iterator[Any]:
    created: list[Collector] = []

    def factory(url: str, **kw: Any) -> Collector:
        collector = Collector(tmp_path, url, **kw)
        collector.log.parent.mkdir(exist_ok=True)
        collector.log.write_text("")
        created.append(collector)
        return collector

    yield factory
    for collector in created:
        collector.kill_all()


def end_of(lines: list[str]) -> int:
    return sum(len(x.encode()) + 1 for x in lines)


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
def test_a_stop_signal_exits_0_with_a_stopped_status_and_a_free_lock(
    make: Any, sig: signal.Signals
) -> None:
    with LoopbackIngest() as server:
        c: Collector = make(server.url)
        proc = c.start()
        c.wait_running()
        written = [log_line(i, user=MARKER) for i in range(15)]
        c.append(*written)
        assert wait_until(lambda: len(server.stored) == 15)
        proc.send_signal(sig)
        out, err = proc.communicate(timeout=15)
        assert proc.returncode == 0
    assert c.status()["process"]["lifecycle"] == "stopped"
    assert c.status()["process"]["exit_reason"] == "requested"
    assert c.offset() == end_of(written)  # (opening the store also proves the lock is free)
    for text in (out, err, json.dumps(c.status())):
        assert FAKE_KEY not in text
        assert MARKER not in text
        assert "Failed password" not in text


def test_a_second_instance_is_rejected_and_the_first_keeps_working(make: Any) -> None:
    with LoopbackIngest() as server:
        c: Collector = make(server.url)
        first = c.start()
        c.wait_running()
        second = c.start()
        second.communicate(timeout=15)
        assert second.returncode == 4
        assert first.poll() is None  # untouched
        c.append(*[log_line(i) for i in range(3)])
        assert wait_until(lambda: len(server.stored) == 3)  # and still delivering
        first.send_signal(signal.SIGTERM)
        first.communicate(timeout=15)
        assert first.returncode == 0
    third = c.start()  # the lock was released by the clean exit
    c.wait_running()
    third.send_signal(signal.SIGTERM)
    third.communicate(timeout=15)
    assert third.returncode == 0


def test_restart_after_sigkill_resends_identical_fingerprints_and_dedups(make: Any) -> None:
    with LoopbackIngest(store_before_hold=True) as server:
        server.hold = threading.Event()  # accepted by the server, answer never delivered
        c: Collector = make(server.url)
        proc = c.start()
        c.wait_running()
        written = [log_line(i) for i in range(10)]
        c.append(*written)
        assert server.arrived.wait(15)
        proc.kill()  # SIGKILL: no cleanup of any kind
        proc.communicate()
        assert proc.returncode == -signal.SIGKILL
        first_try = list(server.requests[0])
        assert len(server.stored) == 10
        assert c.status()["process"]["lifecycle"] == "running"  # the stale evidence of a crash

        unclean = c.command("status", "--state-dir", str(c.state))
        assert unclean.returncode == 6
        assert unclean.stdout.startswith("UNCLEAN")

        server.hold = None
        server.requests.clear()
        restarted = c.start()  # the kernel released the lock; state is intact
        assert wait_until(lambda: len(server.requests) >= 1, 15)
        restarted.send_signal(signal.SIGTERM)  # in flight: it waits for the answer, then commits
        restarted.communicate(timeout=15)
        assert restarted.returncode == 0
        assert c.offset() == end_of(written)
        assert server.requests[0] == first_try  # identical fingerprints
        assert len(server.stored) == 10  # stored once


def test_sigterm_during_a_request_waits_for_the_answer_then_commits(make: Any) -> None:
    with LoopbackIngest() as server:
        server.hold = threading.Event()
        c: Collector = make(server.url)
        proc = c.start()
        c.wait_running()
        written = [log_line(i) for i in range(10)]
        c.append(*written)
        assert server.arrived.wait(15)
        proc.send_signal(signal.SIGTERM)
        with pytest.raises(subprocess.TimeoutExpired):
            proc.communicate(timeout=0.7)  # it is waiting for the in-flight answer
        server.hold.set()
        proc.communicate(timeout=15)
        assert proc.returncode == 0
    assert c.offset() == end_of(written)  # confirmed, therefore committed


def test_a_second_signal_during_a_request_exits_143_without_committing(make: Any) -> None:
    with LoopbackIngest() as server:
        server.hold = threading.Event()
        c: Collector = make(server.url)
        proc = c.start()
        c.wait_running()
        written = [log_line(i) for i in range(10)]
        c.append(*written)
        assert server.arrived.wait(15)
        proc.send_signal(signal.SIGTERM)
        threading.Event().wait(0.4)
        proc.send_signal(signal.SIGTERM)
        proc.communicate(timeout=15)
        assert proc.returncode == 143
        assert c.offset() == 0
        assert c.status()["process"]["exit_reason"] == "forced"
        server.hold.set()


def test_a_permanent_halt_exits_5_and_status_says_why(make: Any) -> None:
    with LoopbackIngest() as server:
        c: Collector = make(server.url, key="soclite_" + "z" * 40)  # the server rejects this key
        proc = c.start()
        c.wait_running()
        c.append(*[log_line(i) for i in range(4)])
        out, err = proc.communicate(timeout=15)
        assert proc.returncode == 5
        assert c.offset() == 0
        shown = c.command("status", "--state-dir", str(c.state))
        assert shown.returncode == 5
        assert "auth_rejected" in shown.stdout
        assert "HALTED" in shown.stdout
    for text in (out, err, shown.stdout, shown.stderr, json.dumps(c.status())):
        assert "z" * 40 not in text
        assert FAKE_KEY not in text


def test_startup_failures_have_distinct_exit_codes_and_no_traceback(
    make: Any, tmp_path: Path
) -> None:
    with LoopbackIngest() as server:
        c: Collector = make(server.url)
        c.state.mkdir()
        c.state.chmod(0o777)
        proc = c.start()
        _, err = proc.communicate(timeout=15)
        assert proc.returncode == 3
        assert "Traceback" not in err
        assert FAKE_KEY not in err

        c.config.write_text("[server\n")
        proc = c.start()
        _, err = proc.communicate(timeout=15)
        assert proc.returncode == 2
        assert "Traceback" not in err
