"""``soc-collector status``: verdicts, stale detection, and hostile status files."""

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from soc_collector.cli import main
from soc_collector.health import StatusExit, StatusUnavailable, load_status, summarize
from soc_collector.status import STATUS_NAME

NOW = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)


def document(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "version": 1,
        "updated_at": NOW.isoformat(),
        "state": "running",
        "halt_reason": None,
        "operator_action": None,
        "source_problems": [],
        "process": {
            "pid": os.getpid(),
            "started_at": (NOW - timedelta(hours=1)).isoformat(),
            "version": "0.1.0",
            "lifecycle": "running",
            "exit_reason": None,
            "exit_code": None,
        },
        "counters": {"events_sent": 12, "events_duplicate": 1, "events_rejected": 0},
        "gauges": {"pending_events": 0, "sources_with_problems": 0},
    }
    data.update(overrides)
    return data


def with_process(**fields: Any) -> dict[str, Any]:
    doc = document()
    doc["process"].update(fields)
    return doc


def alive(_: int) -> bool:
    return True


def dead(_: int) -> bool:
    return False


def verdict(doc: dict[str, Any], *, is_alive: Any = alive, now: datetime = NOW) -> StatusExit:
    return summarize(doc, now=now, alive=is_alive).exit_code


def test_a_healthy_running_collector_is_ok() -> None:
    summary = summarize(document(), now=NOW, alive=alive)
    assert summary.exit_code is StatusExit.OK
    assert summary.headline.startswith("OK")
    assert any("events_sent=12" in line for line in summary.lines)


@pytest.mark.parametrize("state", ["backing_off", "stalled"])
def test_a_delivery_problem_is_degraded(state: str) -> None:
    assert verdict(document(state=state)) is StatusExit.DEGRADED


def test_source_problems_are_degraded_and_named_by_kind_only() -> None:
    doc = document(
        source_problems=[{"source": "/var/log/auth.log", "problems": ["source_missing"]}]
    )
    summary = summarize(doc, now=NOW, alive=alive)
    assert summary.exit_code is StatusExit.DEGRADED
    assert any("source_missing" in line for line in summary.lines)
    assert not any("/var/log" in line for line in summary.lines)


def test_halted_shows_the_reason_and_what_to_do() -> None:
    doc = with_process(lifecycle="halted", exit_code=5)
    doc.update(state="halted", halt_reason="auth_rejected")
    summary = summarize(doc, now=NOW, alive=dead)
    assert summary.exit_code is StatusExit.HALTED
    assert int(summary.exit_code) == 5
    text = "\n".join(summary.lines)
    assert "auth_rejected" in text
    assert "API key" in text  # the instruction comes from this program, not from the file


def test_a_clean_stop_is_ok() -> None:
    assert verdict(with_process(lifecycle="stopped"), is_alive=dead) is StatusExit.OK


def test_a_failed_run_is_unclean() -> None:
    assert verdict(with_process(lifecycle="failed"), is_alive=dead) is StatusExit.UNCLEAN


@pytest.mark.parametrize("lifecycle", ["starting", "running", "stopping"])
def test_a_live_lifecycle_with_a_dead_pid_is_unclean(lifecycle: str) -> None:
    assert verdict(with_process(lifecycle=lifecycle), is_alive=dead) is StatusExit.UNCLEAN


def test_a_silent_collector_is_unclean_even_if_the_pid_exists() -> None:
    later = NOW + timedelta(seconds=300)
    assert verdict(document(), now=later) is StatusExit.UNCLEAN


def test_an_old_stopped_status_is_not_stale() -> None:
    later = NOW + timedelta(days=30)
    assert verdict(with_process(lifecycle="stopped"), now=later, is_alive=dead) is StatusExit.OK


# --- hostile or broken files ------------------------------------------------------------------------


def test_nothing_unvalidated_is_ever_printed() -> None:
    evil = "\x1b[31mred\x1b[0m alice 203.0.113.9 Failed password"
    doc = document(
        state="running",
        halt_reason=evil,
        operator_action=evil,
        source_problems=[{"source": evil, "problems": [evil, "source_missing"]}],
        counters={"events_sent": evil},
    )
    doc["process"]["version"] = evil
    summary = summarize(doc, now=NOW, alive=alive)
    text = summary.headline + "\n".join(summary.lines)
    assert "\x1b" not in text
    assert "alice" not in text
    assert "203.0.113.9" not in text
    assert "Failed password" not in text


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(state="nonsense"),
        lambda d: d.update(updated_at="yesterday"),
        lambda d: d.update(updated_at="2026-12-04T12:00:00"),  # no timezone
        lambda d: d["process"].update(lifecycle="exploding"),
        lambda d: d.update(process="not a table"),
    ],
)
def test_malformed_documents_are_unavailable(mutate: Any) -> None:
    doc = document()
    mutate(doc)
    with pytest.raises(StatusUnavailable):
        summarize(doc, now=NOW, alive=alive)


def write_status(state_dir: Path, content: bytes | str) -> Path:
    state_dir.mkdir(exist_ok=True)
    path = state_dir / STATUS_NAME
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return path


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b"{not json", "malformed"),
        (b"[]", "malformed"),
        (b'{"a": NaN}', "malformed"),
        (b"\xff\xfe", "malformed"),
        (b"x" * (2 << 20), "too_large"),
    ],
)
def test_unusable_files_are_reported_without_echoing_them(
    tmp_path: Path, content: bytes, reason: str
) -> None:
    write_status(tmp_path / "state", content)
    with pytest.raises(StatusUnavailable) as info:
        load_status(tmp_path / "state")
    assert info.value.reason == reason


def test_missing_symlinked_and_special_files_are_unavailable(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    with pytest.raises(StatusUnavailable) as missing:
        load_status(state)
    assert missing.value.reason == "missing"
    target = tmp_path / "real.json"
    target.write_text(json.dumps(document()))
    (state / STATUS_NAME).symlink_to(target)
    with pytest.raises(StatusUnavailable) as link:
        load_status(state)
    assert link.value.reason == "symlink"
    (state / STATUS_NAME).unlink()
    os.mkfifo(state / STATUS_NAME)  # must not hang
    with pytest.raises(StatusUnavailable) as special:
        load_status(state)
    assert special.value.reason == "not_regular"


# --- through the CLI -----------------------------------------------------------------------------------


def test_cli_prints_the_summary_and_exits_with_the_verdict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = with_process(lifecycle="stopped")
    doc["updated_at"] = datetime.now(UTC).isoformat()
    write_status(tmp_path / "state", json.dumps(doc))
    assert main(["status", "--state-dir", str(tmp_path / "state")]) == 0
    out = capsys.readouterr().out
    assert out.startswith("STOPPED")


def test_cli_reads_the_state_dir_from_a_config_without_needing_credentials(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SOC_COLLECTOR_API_KEY", raising=False)
    doc = with_process(lifecycle="stopped")
    doc["updated_at"] = datetime.now(UTC).isoformat()
    write_status(tmp_path / "state", json.dumps(doc))
    config = tmp_path / "c.toml"
    config.write_text(f'[collector]\nstate_dir = "{tmp_path / "state"}"\n')
    assert main(["status", "--config", str(config)]) == 0


def test_cli_exit_codes_for_unavailable_and_unclean(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["status", "--state-dir", str(tmp_path / "nowhere")]) == 3
    assert "status unavailable: missing" in capsys.readouterr().err
    finished = subprocess.run([sys.executable, "-c", "pass"], check=True)
    assert finished.returncode == 0
    doc = document()
    doc["process"]["pid"] = 2**22 + 12345  # a pid that is not running
    doc["updated_at"] = datetime.now(UTC).isoformat()
    write_status(tmp_path / "state", json.dumps(doc))
    assert main(["status", "--state-dir", str(tmp_path / "state")]) == 6
    assert capsys.readouterr().out.startswith("UNCLEAN")
