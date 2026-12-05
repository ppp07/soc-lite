"""Small additions the runner relies on: the lock error, active source problems, preflight."""

from datetime import UTC
from pathlib import Path, PurePosixPath

import pytest

from soc_collector.config import SourceConfig
from soc_collector.errors import LockHeldError, StateError
from soc_collector.fsutil import SourceProblem
from soc_collector.runner import check_state_dir, preflight_sources
from soc_collector.state import CheckpointStore
from soc_collector.tailer import LogTailer, NoticeKind


def test_the_lock_error_is_a_state_error_with_the_same_message(tmp_path: Path) -> None:
    first = CheckpointStore.open(tmp_path / "s", [])
    try:
        with pytest.raises(LockHeldError, match="Another collector instance") as info:
            CheckpointStore.open(tmp_path / "s", [])
        assert isinstance(info.value, StateError)  # existing `except StateError` still works
    finally:
        first.close()
    CheckpointStore.open(tmp_path / "s", []).close()  # released by close()


def test_active_problems_appear_and_clear(tmp_path: Path) -> None:
    log = tmp_path / "auth.log"
    store = CheckpointStore.open(tmp_path / "s", [PurePosixPath(log)])
    tailer = LogTailer(PurePosixPath(log), store)
    try:
        assert tailer.active_problems == frozenset()
        tailer.poll()
        assert tailer.active_problems == {NoticeKind.SOURCE_MISSING}
        log.write_text("")
        tailer.poll()
        assert tailer.active_problems == frozenset()  # recovery is visible
        assert isinstance(tailer.active_problems, frozenset)  # a copy: read-only
    finally:
        tailer.close()
        store.close()


def source(path: Path) -> SourceConfig:
    return SourceConfig(PurePosixPath(path), "UTC", UTC)


def test_preflight_classifies_each_path(tmp_path: Path) -> None:
    ok, link_target = tmp_path / "ok.log", tmp_path / "t.log"
    ok.write_text("")
    link_target.write_text("")
    (tmp_path / "link.log").symlink_to(link_target)
    (tmp_path / "dir.log").mkdir()
    report = preflight_sources(
        [
            source(p)
            for p in (ok, tmp_path / "gone.log", tmp_path / "link.log", tmp_path / "dir.log")
        ]
    )
    assert [c.problem for c in report.checks] == [
        None,
        SourceProblem.MISSING,
        SourceProblem.SYMLINK,
        SourceProblem.NOT_REGULAR,
    ]
    assert not report.fatal  # one usable source: start and report


@pytest.mark.parametrize(
    ("names", "fatal"),
    [
        (["gone"], False),  # all missing: allowed
        (["gone", "gone2"], False),
        (["dir"], True),  # exists but unusable, nothing usable
        (["gone", "dir"], True),
        (["ok", "dir"], False),
    ],
)
def test_the_startup_failure_rule(tmp_path: Path, names: list[str], fatal: bool) -> None:
    (tmp_path / "ok").write_text("")
    (tmp_path / "dir").mkdir()
    assert preflight_sources([source(tmp_path / n) for n in names]).fatal is fatal


def test_check_state_dir_never_creates_anything(tmp_path: Path) -> None:
    assert check_state_dir(tmp_path / "new") is None
    assert not (tmp_path / "new").exists()
    assert "does not exist" in (check_state_dir(tmp_path / "no" / "deeper") or "")
    unsafe = tmp_path / "unsafe"
    unsafe.mkdir()
    unsafe.chmod(0o777)
    assert "writable by group or others" in (check_state_dir(unsafe) or "")
