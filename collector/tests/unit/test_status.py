"""The operator status file."""

import json
import os
import stat
from pathlib import Path

import pytest

from soc_collector.state import CheckpointStore
from soc_collector.status import STATUS_NAME, StatusWriter


class Mono:
    now = 100.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def state_dir(tmp_path: Path) -> Path:
    path = tmp_path / "state"
    CheckpointStore.open(path, []).close()  # creates it 0700 like the collector does
    return path


def test_written_atomically_with_private_permissions(state_dir: Path) -> None:
    writer = StatusWriter(state_dir)
    assert writer.write({"state": "running"}, state="running")
    target = state_dir / STATUS_NAME
    assert json.loads(target.read_text())["state"] == "running"
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600
    assert [p.name for p in state_dir.glob("*.tmp")] == []


def test_rate_limited_unless_the_state_changes_or_forced(state_dir: Path) -> None:
    clock = Mono()
    writer = StatusWriter(state_dir, min_interval=5, monotonic=clock)
    assert writer.write({"n": 1}, state="running")
    clock.now += 1
    assert not writer.write({"n": 2}, state="running")
    assert json.loads((state_dir / STATUS_NAME).read_text())["n"] == 1
    assert writer.write({"n": 3}, state="halted")  # a transition is always written
    clock.now += 1
    assert writer.write({"n": 4}, state="halted", force=True)
    clock.now += 6
    assert writer.write({"n": 5}, state="halted")


def test_a_write_failure_never_raises(state_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    writer = StatusWriter(state_dir / "missing")
    assert not writer.write({"state": "running"}, state="running")
    assert "could not be written" in caplog.text
