"""``soc-collector run`` and ``check-config --check-sources`` through ``main()``.

Real signals are delivered to this very process (``os.kill``); the handlers are installed from
the main thread by the CLI and restored afterwards. The server is a loopback listener on an
ephemeral port, so nothing outside the test is touched.
"""

import os
import signal
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from soc_collector.cli import main
from soc_collector.secrets import ENV_API_KEY
from soc_collector.state import CheckpointStore
from soc_collector.tailer import LogTailer
from tests.conftest import FAKE_KEY
from tests.delivery_support import log_line
from tests.loopback import LoopbackIngest, source_attached, wait_until, write_toml


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV_API_KEY, FAKE_KEY)


def send_when(
    condition: Callable[[], bool], *signals: signal.Signals, gap: float = 0.4
) -> threading.Thread:
    """Deliver ``signals`` to this process once ``condition`` holds (event-driven, not timed)."""

    def fire() -> None:
        wait_until(condition, 30)
        for number, sig in enumerate(signals):
            if number:
                threading.Event().wait(gap)
            os.kill(os.getpid(), sig)

    thread = threading.Thread(target=fire, daemon=True)
    thread.start()
    return thread


def checkpoint_offset(tmp_path: Path) -> int:
    log = str(tmp_path / "logs" / "auth.log")
    store = CheckpointStore.open(tmp_path / "state", [log])
    try:
        state = store.get(log)
        return state.offset if state else 0
    finally:
        store.close()


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_a_stop_signal_shuts_down_cleanly_and_restores_the_process(
    tmp_path: Path, sig: signal.Signals
) -> None:
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    umask = os.umask(0o022)
    os.umask(umask)
    with LoopbackIngest() as server:
        config = tmp_path / "c.toml"
        write_toml(config, tmp_path, server.url)
        log = tmp_path / "logs" / "auth.log"
        log.write_text("")  # exists at start, so lines appended later are read from the start

        def append_later() -> None:
            wait_until(lambda: source_attached(tmp_path / "state", log))
            with log.open("a") as handle:
                handle.write("".join(log_line(i) + "\n" for i in range(12)))

        threading.Thread(target=append_later, daemon=True).start()
        send_when(lambda: len(server.stored) == 12, sig)
        assert main(["run", "--config", str(config)]) == 0
        assert len(server.stored) == 12
    assert {s: signal.getsignal(s) for s in before} == before  # handlers restored
    assert os.umask(umask) == umask  # umask restored
    assert checkpoint_offset(tmp_path) > 0


def test_lines_appended_once_attached_are_sent_even_if_the_first_poll_is_slow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression test for the race behind the flaky signal tests.

    ``lifecycle == running`` and ``delivery_status.json`` are published before the tailer's first poll,
    and with no checkpoint a source starts at the end of the file as it is at attach time. A test that
    appends on the status file can therefore lose its lines on a slow machine (the CI failures showed
    0 events delivered). Waiting for ``source_attached`` (the write-ahead checkpoint) must be enough, however
    late the first poll is, so the first poll is delayed here on purpose.
    """
    original = LogTailer.poll
    first = [True]

    def slow_first_poll(self: LogTailer) -> object:
        if first[0]:
            first[0] = False
            time.sleep(0.6)
        return original(self)

    monkeypatch.setattr(LogTailer, "poll", slow_first_poll)
    with LoopbackIngest() as server:
        config = tmp_path / "c.toml"
        write_toml(config, tmp_path, server.url)
        log = tmp_path / "logs" / "auth.log"
        log.write_text("")

        def append_later() -> None:
            assert wait_until(lambda: source_attached(tmp_path / "state", log))
            with log.open("a") as handle:
                handle.write("".join(log_line(i) + "\n" for i in range(12)))

        threading.Thread(target=append_later, daemon=True).start()
        send_when(lambda: len(server.stored) == 12, signal.SIGTERM)
        assert main(["run", "--config", str(config)]) == 0
        assert len(server.stored) == 12


def test_a_second_signal_forces_the_exit_without_committing(tmp_path: Path) -> None:
    with LoopbackIngest() as server:
        server.hold = threading.Event()  # the request is stuck, like an unresponsive server
        config = tmp_path / "c.toml"
        write_toml(config, tmp_path, server.url)
        log = tmp_path / "logs" / "auth.log"
        log.write_text("")

        def append_later() -> None:
            wait_until(lambda: source_attached(tmp_path / "state", log))
            with log.open("a") as handle:
                handle.write("".join(log_line(i) + "\n" for i in range(5)))

        threading.Thread(target=append_later, daemon=True).start()
        send_when(server.arrived.is_set, signal.SIGTERM, signal.SIGTERM)
        try:
            assert main(["run", "--config", str(config)]) == 143
        finally:
            server.hold.set()
        assert server.arrived.is_set()
    assert checkpoint_offset(tmp_path) == 0  # never confirmed, never committed
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL


def test_invalid_configuration_exits_2_without_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["run", "--config", str(tmp_path / "missing.toml")]) == 2
    bad = tmp_path / "bad.toml"
    bad.write_text("[server\n")
    assert main(["run", "--config", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert FAKE_KEY not in err


def test_a_missing_api_key_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(ENV_API_KEY)
    config = tmp_path / "c.toml"
    write_toml(config, tmp_path, "https://soc.example.org")
    assert main(["run", "--config", str(config)]) == 2
    assert "No API key" in capsys.readouterr().err


def test_a_second_instance_exits_4(tmp_path: Path) -> None:
    config = tmp_path / "c.toml"
    write_toml(config, tmp_path, "https://soc.example.org")
    holder = CheckpointStore.open(tmp_path / "state", [])
    try:
        assert main(["run", "--config", str(config)]) == 4
    finally:
        holder.close()


# --- check-config --check-sources -------------------------------------------------------------------


def test_check_sources_reports_each_source_and_takes_no_lock(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "c.toml"
    write_toml(config, tmp_path, "https://soc.example.org")
    holder = CheckpointStore.open(tmp_path / "state", [])  # a running collector's lock
    try:
        assert main(["check-config", "--config", str(config), "--check-sources"]) == 0
    finally:
        holder.close()
    out = capsys.readouterr().out
    assert "source missing" in out  # allowed
    assert "state dir ok" in out


def test_check_sources_fails_when_only_unusable_sources_exist(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "c.toml"
    write_toml(config, tmp_path, "https://soc.example.org")
    (tmp_path / "logs" / "auth.log").mkdir()
    assert main(["check-config", "--config", str(config), "--check-sources"]) == 3
    captured = capsys.readouterr()
    assert "not_regular" in captured.out
    assert "no usable log source" in captured.err


def test_check_sources_flags_an_unsafe_state_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "c.toml"
    write_toml(config, tmp_path, "https://soc.example.org")
    (tmp_path / "logs" / "auth.log").write_text("")
    state = tmp_path / "state"
    state.mkdir()
    state.chmod(0o777)
    assert main(["check-config", "--config", str(config), "--check-sources"]) == 3
    assert "writable by group or others" in capsys.readouterr().err


def test_plain_check_config_is_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "c.toml"
    write_toml(config, tmp_path, "https://soc.example.org")
    assert main(["check-config", "--config", str(config)]) == 0
    out = capsys.readouterr().out
    assert "Configuration OK." in out
    assert FAKE_KEY not in out
    assert not (tmp_path / "state").exists()  # nothing is created by a plain check
