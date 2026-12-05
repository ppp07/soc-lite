"""Crash and duplicate-delivery behaviour: at-least-once with stable fingerprints, no silent loss."""

import os
import random
from pathlib import Path

import pytest

from soc_collector.errors import StateError
from soc_collector.mapping import fingerprint
from soc_collector.state import CHECKPOINT_NAME
from soc_collector.tailer import NoticeKind, TailedLine
from tests.rig import Rig, texts


def delivered_set(rig: Rig, lines: list[TailedLine]) -> set[str]:
    return {fingerprint(rig.store.host_id, line.origin) for line in lines}


# --- crash around checkpoint persistence -------------------------------------------------------


def test_a_failed_checkpoint_write_leaves_the_tailer_consistent_and_retryable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    lines = rig.poll(commit=False)
    real = os.replace

    def broken(src: object, dst: object) -> None:
        if str(dst).endswith(CHECKPOINT_NAME):
            raise OSError(5, "simulated")
        real(src, dst)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "replace", broken)
    with pytest.raises(StateError):
        rig.tailer.commit(lines[-1].end)
    monkeypatch.undo()
    rig.tailer.commit(lines[-1].end)  # same call, now succeeds: commit is safe to repeat
    stored = rig.store.get(rig.key)
    assert stored is not None
    assert stored.offset == lines[-1].end.offset


def test_a_crash_before_the_checkpoint_is_written_redelivers_with_identical_fingerprints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b", "c")
    first = rig.poll(commit=False)
    monkeypatch.setattr(os, "replace", lambda *_: (_ for _ in ()).throw(OSError(5, "power cut")))
    with pytest.raises(StateError):
        rig.tailer.commit(first[-1].end)
    monkeypatch.undo()
    rig.restart()
    second = rig.drain()
    assert texts(second) == ["a", "b", "c"]
    assert delivered_set(rig, first) == delivered_set(rig, second)  # the backend dedups these


def test_a_crash_after_the_checkpoint_is_written_delivers_nothing_twice(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    lines = rig.poll()
    rig.restart()
    assert rig.drain() == []
    assert texts(lines) == ["a", "b"]


def test_a_crash_during_a_write_ahead_generation_switch_loses_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.write_lines("tail")
    rig.rotate_rename()
    rig.write_lines("n1")
    real = os.replace
    calls = {"n": 0}

    def flaky(src: object, dst: object) -> None:
        if str(dst).endswith(CHECKPOINT_NAME):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError(5, "crash while persisting the new generation")
        real(src, dst)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "replace", flaky)
    with pytest.raises(StateError):
        rig.poll()
    monkeypatch.undo()
    rig.restart()
    assert texts(rig.drain()) == ["tail", "n1"]


def test_a_truncated_checkpoint_file_quarantines_and_never_crashes_the_tailer(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    path = rig.state_dir / CHECKPOINT_NAME
    path.write_bytes(path.read_bytes()[:20])  # torn file (not possible with atomic writes; defend)
    rig.open()
    rig.write_lines("c")
    assert texts(rig.drain()) == ["a", "b", "c"]  # from_start policy: reread, deduplicated
    assert (rig.state_dir / (CHECKPOINT_NAME + ".corrupt")).exists()


def test_a_lost_checkpoint_without_from_start_skips_to_the_end_and_says_so(tmp_path: Path) -> None:
    rig = Rig(tmp_path)  # default: start at the end
    rig.write_lines("a")
    rig.drain()
    rig.write_lines("unread")
    rig.tailer.close()
    rig.store.close()
    (rig.state_dir / CHECKPOINT_NAME).unlink()
    rig.open()
    assert rig.drain() == []
    assert NoticeKind.STARTED_AT_END in rig.kinds()  # documented gap: stated, never silent


def test_a_stale_checkpoint_for_a_file_that_was_replaced_is_not_applied(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("old-a", "old-b", "old-c")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    rig.log.unlink()
    rig.log.write_bytes(b"x\n")  # shorter than the recorded offset
    rig.open()
    assert texts(rig.drain()) == ["x"]


def test_a_checkpoint_whose_offset_is_beyond_the_file_is_handled(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a" * 50, "b" * 50)
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    with rig.log.open("r+b") as handle:
        handle.truncate(10)
    rig.open()
    rig.write_lines("new")
    out = texts(rig.drain())
    assert out[-1] == "new" or "new" in out[-1]


def test_a_tampered_checkpoint_offset_cannot_skip_content_silently(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("line-one", "line-two")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    rig.write_lines("line-three")
    import json

    path = rig.state_dir / CHECKPOINT_NAME
    doc = json.loads(path.read_bytes())
    entry = doc["sources"][str(rig.key)]
    entry["offset"] = entry["offset"] + 3  # lands mid-line, anchor hash no longer matches
    path.write_bytes(json.dumps(doc).encode())
    path.chmod(0o600)
    rig.open()
    out = texts(rig.drain())
    assert "line-three" in " ".join(out)  # the genuinely unread line is still delivered


# --- duplicates are exactly reproducible -------------------------------------------------------


def test_redelivery_after_every_possible_crash_point_reproduces_the_same_fingerprints(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines(*(f"line-{i}" for i in range(6)))
    reference = rig.poll(commit=False)
    expected = delivered_set(rig, reference)
    for committed_upto in range(len(reference) + 1):
        rig.restart()
        # restart returned to the persisted position; commit a prefix then crash again
        again = rig.poll(commit=False)
        if again and committed_upto:
            rig.tailer.commit(again[min(committed_upto, len(again)) - 1].end)
    rig.restart()
    final = rig.drain()
    seen = delivered_set(rig, reference) | delivered_set(rig, final)
    assert seen == expected


# --- randomised crash / rotation / lag test ----------------------------------------------------


@pytest.mark.parametrize("seed", range(150))
def test_chaos_every_written_line_is_delivered_at_least_once_and_in_order(
    tmp_path: Path, seed: int
) -> None:
    """Random appends, rename and copytruncate rotations, commit lag and hard restarts.

    Unique lines mean any loss is visible. Copytruncate here follows logrotate's order (copy,
    then truncate) with no writes in between, which is the only case that is lossless by nature.
    """
    rng = random.Random(seed)  # noqa: S311 - deterministic test data, not security
    rig = Rig(tmp_path, from_start=True, max_lines=rng.choice([3, 10, 1000]))
    written: list[str] = []
    received: list[TailedLine] = []
    counter = 0
    sequence = 0

    def write(n: int) -> None:
        nonlocal counter
        lines = [f"msg-{counter + i:06d}" for i in range(n)]
        counter += n
        written.extend(lines)
        rig.write_lines(*lines)

    def shift_rotated() -> None:
        nonlocal sequence
        for n in range(sequence, 0, -1):
            src = rig.logs / f"auth.log.{n}"
            if src.exists():
                os.replace(src, rig.logs / f"auth.log.{n + 1}")
        sequence += 1  # no retention limit: deleting old files is a (reported) loss by design

    write(1)
    received += rig.drain()  # the first run is over: from here on there is a checkpoint to honour
    for _ in range(rng.randint(25, 60)):
        action = rng.choices(
            ["write", "poll", "poll_nocommit", "restart", "rename", "copytruncate"],
            weights=[6, 6, 3, 2, 1.5, 1.5],
        )[0]
        if action == "write":
            write(rng.randint(1, 6))
        elif action in {"poll", "poll_nocommit"}:
            batch = rig.poll(commit=action == "poll")
            received += batch
        elif action == "restart":
            rig.restart()
        elif action == "rename":
            if not rig.log.exists():
                continue  # nothing has been written yet: there is nothing to rotate
            shift_rotated()
            rig.rotate_rename("auth.log.1")
        else:
            stored = rig.store.get(rig.key)
            if stored is None or stored.offset == 0:
                continue  # documented limit: with nothing committed there is no content to match
            shift_rotated()
            rig.rotate_copytruncate("auth.log.1")
    rig.restart()
    received += rig.drain()

    got = texts(received)
    assert set(written) <= set(got), f"lost: {sorted(set(written) - set(got))[:5]}"
    # first-delivery order equals write order (duplicates may repeat, never reorder)
    firsts = list(dict.fromkeys(got))
    assert firsts == written
    # duplicates, if any, carry identical fingerprints for identical lines
    by_text: dict[str, set[str]] = {}
    for line in received:
        by_text.setdefault(line.text, set()).add(fingerprint(rig.store.host_id, line.origin))
    assert all(len(prints) == 1 for prints in by_text.values())
