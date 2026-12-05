"""Rotation: rename-and-create, copytruncate, replacement; generation identity; no silent skips."""

import os
from pathlib import Path

import pytest

from soc_collector.mapping import fingerprint
from soc_collector.tailer import NoticeKind
from tests.rig import Rig, texts


def generations(lines: list) -> list[str]:  # type: ignore[type-arg]
    seen: list[str] = []
    for line in lines:
        if line.origin.generation_id not in seen:
            seen.append(line.origin.generation_id)
    return seen


# --- rename-and-create (logrotate default) -----------------------------------------------------


def test_rename_and_create_reads_the_tail_of_the_old_file_then_the_new_one(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    assert texts(rig.drain()) == ["a", "b"]
    rig.write_lines("c")  # written, not yet read, when rotation happens
    rig.rotate_rename()
    rig.write_lines("d", "e")
    lines = rig.drain()
    assert texts(lines) == ["c", "d", "e"]  # the unread tail is NOT lost
    assert len(generations(lines)) == 2
    assert NoticeKind.ROTATED in rig.kinds()
    assert NoticeKind.DRAINED_ROTATED_FILE in rig.kinds()


def test_the_generation_changes_exactly_once_per_rotation(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    seen = []
    for i in range(4):
        rig.write_lines(f"g{i}-1", f"g{i}-2")
        seen += rig.drain()
        rig.rotate_rename("auth.log.1")
    assert len(generations(seen)) == 4
    for gen in generations(seen):
        assert len([x for x in seen if x.origin.generation_id == gen]) == 2


def test_the_generation_is_stable_when_nothing_rotates(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    first = rig.drain()
    gen = rig.tailer.generation_id
    for i in range(5):
        rig.write_lines(f"x{i}")
        rig.drain()
        assert rig.tailer.generation_id == gen
    rig.restart()
    rig.write_lines("after restart")
    (line,) = rig.drain()
    assert line.origin.generation_id == first[0].origin.generation_id  # survives a restart


def test_offsets_restart_at_zero_in_the_new_generation_with_distinct_fingerprints(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("same")
    old = rig.drain()
    rig.rotate_rename()
    rig.write_lines("same")
    (new,) = rig.drain()
    assert new.origin.offset == old[0].origin.offset == 0
    host = rig.store.host_id
    assert fingerprint(host, new.origin) != fingerprint(host, old[0].origin)


def test_rotation_without_a_new_file_waits_then_reads_it_from_the_start(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.write_lines("tail")
    rig.rotate_rename(create=False)  # logrotate between rename and create
    assert texts(rig.drain()) == ["tail"]
    assert NoticeKind.SOURCE_MISSING in rig.kinds()
    rig.write_lines("n1")
    assert texts(rig.drain()) == ["n1"]


def test_a_partial_last_line_in_the_rotated_file_is_flushed_not_lost(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.append("unterminated")
    rig.rotate_rename()
    rig.write_lines("n1")
    assert texts(rig.drain()) == ["unterminated", "n1"]


def test_the_rotated_file_is_found_by_content_after_a_restart(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    rig.write_lines("late")  # arrived while the collector was down, then the file rotated
    rig.rotate_rename()
    rig.write_lines("n1")
    rig.open()
    assert texts(rig.drain()) == ["late", "n1"]


def test_dateext_naming_is_recognised(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    rig.write_lines("late")
    rig.rotate_rename("auth.log-20261204")
    rig.write_lines("n1")
    rig.open()
    assert texts(rig.drain()) == ["late", "n1"]


def test_two_rotations_while_down_do_not_skip_the_middle_file(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    rig.write_lines("tail-of-first")
    rig.rotate_rename("auth.log.1")
    rig.write_lines("middle-1", "middle-2")
    # second rotation: .1 becomes .2, the middle file becomes .1
    os.replace(rig.logs / "auth.log.1", rig.logs / "auth.log.2")
    rig.rotate_rename("auth.log.1")
    rig.write_lines("current")
    rig.open()
    out = texts(rig.drain())
    assert out == ["tail-of-first", "middle-1", "middle-2", "current"]


def test_a_rotated_file_that_cannot_be_found_is_reported_not_silent(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    rig.write_lines("lost")
    os.unlink(rig.log)  # rotated away and deleted: the unread line is unrecoverable
    rig.log.write_bytes(b"fresh\n")
    rig.open()
    assert texts(rig.drain()) == ["fresh"]
    assert NoticeKind.ROTATION_GAP in rig.kinds()


def test_a_compressed_rotated_file_is_a_reported_gap(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    rig.write_lines("late")
    rig.rotate_rename("auth.log.1.gz")  # compressed immediately: cannot be read here
    rig.write_lines("n1")
    rig.open()
    assert texts(rig.drain()) == ["n1"]
    assert NoticeKind.ROTATION_GAP in rig.kinds()


def test_unrelated_siblings_are_never_mistaken_for_rotated_logs(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    (rig.logs / "auth.log.bak").write_bytes(b"a\nattacker line\n")
    (rig.logs / "auth.log.old").write_bytes(b"a\nattacker line\n")
    os.unlink(rig.log)
    rig.log.write_bytes(b"fresh\n")
    rig.open()
    out = texts(rig.drain())
    assert "attacker line" not in out
    assert out == ["fresh"]


def test_a_forged_sibling_with_identical_head_but_different_content_is_not_adopted(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("line-one", "line-two")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    rig.write_lines("real-late-line")
    os.unlink(rig.log)
    (rig.logs / "auth.log.1").write_bytes(b"line-one\nline-TWO\nforged\n")  # wrong anchor
    rig.log.write_bytes(b"fresh\n")
    rig.open()
    out = texts(rig.drain())
    assert "forged" not in out
    assert NoticeKind.ROTATION_GAP in rig.kinds()


# --- copytruncate ------------------------------------------------------------------------------


def test_copytruncate_continues_in_a_new_generation_without_rereading(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    assert texts(rig.drain()) == ["a", "b"]
    rig.rotate_copytruncate()
    rig.write_lines("c", "d")
    lines = rig.drain()
    assert texts(lines) == ["c", "d"]  # a and b are in the copy but were already delivered
    # shorter than before -> TRUNCATED; regrown to the same size -> REWRITTEN (anchor mismatch)
    assert {NoticeKind.TRUNCATED, NoticeKind.REWRITTEN} & set(rig.kinds())
    assert len(generations(lines)) == 1
    assert lines[0].origin.offset == 0


def test_copytruncate_recovers_the_unread_tail_from_the_copy(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    rig.drain()
    rig.write_lines("unread-1", "unread-2")
    rig.rotate_copytruncate()
    rig.write_lines("c")
    assert texts(rig.drain()) == ["unread-1", "unread-2", "c"]


def test_copytruncate_when_the_new_file_has_already_grown_past_the_old_offset(
    tmp_path: Path,
) -> None:
    """Size alone cannot show the truncation; the anchor hash must."""
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    rig.drain()
    rig.rotate_copytruncate()
    rig.write_lines(*(f"new-{i:03d}" for i in range(50)))  # now larger than before
    out = texts(rig.drain())
    assert out == [f"new-{i:03d}" for i in range(50)]


def test_repeated_copytruncate_cycles_deliver_everything_once(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    expected: list[str] = []
    got: list[str] = []
    for i in range(6):
        batch = [f"c{i}-{j}" for j in range(3)]
        expected += batch
        rig.write_lines(*batch)
        got += texts(rig.drain())
        rig.rotate_copytruncate()
    assert got == expected


def test_copytruncate_survives_a_restart_between_truncate_and_read(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    rig.drain()
    rig.rotate_copytruncate()
    rig.restart()
    rig.write_lines("c")
    assert texts(rig.drain()) == ["c"]


# --- replacement / generation changes ----------------------------------------------------------


def test_a_replaced_file_with_new_content_is_a_new_generation(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("old1", "old2")
    old = rig.drain()
    replacement = rig.logs / "replacement"
    replacement.write_bytes(b"brand-new-1\nbrand-new-2\n")
    os.replace(replacement, rig.log)  # atomic replacement, no rotated sibling anywhere
    new = rig.drain()
    assert texts(new) == ["brand-new-1", "brand-new-2"]
    assert new[0].origin.generation_id != old[0].origin.generation_id


def test_an_in_place_rewrite_is_detected_and_starts_a_new_generation(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("aaaaaaaa", "bbbbbbbb")
    old = rig.drain()
    rig.log.write_bytes(b"XXXXXXXX\nYYYYYYYY\nZZZZZZZZ\n")  # same inode, longer, different content
    new = rig.drain()
    assert texts(new) == ["XXXXXXXX", "YYYYYYYY", "ZZZZZZZZ"]
    assert new[0].origin.generation_id != old[0].origin.generation_id
    assert NoticeKind.REWRITTEN in rig.kinds()


def test_an_inode_reused_by_a_different_file_is_still_noticed(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("original-one", "original-two")
    old = rig.drain()
    rig.log.unlink()
    rig.log.write_bytes(b"impostor-one\nimpostor-two\nimpostor-three\n")  # may reuse the inode
    new = rig.drain()
    assert texts(new) == ["impostor-one", "impostor-two", "impostor-three"]
    assert new[0].origin.generation_id != old[0].origin.generation_id


def test_appending_never_changes_the_generation(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("same-prefix", "second")
    first = rig.drain()
    rig.write_lines("same-prefix", "second")  # repeated text appended: must not look like a rewrite
    second = rig.drain()
    assert texts(second) == ["same-prefix", "second"]
    assert second[0].origin.generation_id == first[0].origin.generation_id


def test_a_short_file_truncated_to_zero_then_regrown(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    with rig.log.open("r+b") as handle:
        handle.truncate(0)
    assert rig.drain() == []
    rig.write_lines("b")
    assert texts(rig.drain()) == ["b"]


def test_an_uncommitted_line_is_not_lost_when_a_rotation_happens(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    delivered = rig.poll(commit=False)  # handed out, not acknowledged
    rig.rotate_rename()
    rig.write_lines("c")
    more = rig.poll(commit=False)
    assert texts(delivered + more)[:2] == ["a", "b"]
    everything = delivered + more
    rig.tailer.commit(everything[-1].end)
    rest = rig.drain()
    assert "c" in texts(more + rest)


def test_the_new_generation_is_persisted_only_after_the_old_one_is_fully_committed(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    first = rig.poll(commit=False)
    old_gen = first[0].origin.generation_id
    rig.rotate_rename()
    rig.write_lines("n1")
    for _ in range(5):
        rig.poll(commit=False)  # reads, but acknowledges nothing
    stored = rig.store.get(rig.key)
    assert stored is not None
    assert stored.generation_id == old_gen  # a crash now must still resume the OLD generation
    assert stored.offset == 0


@pytest.mark.parametrize("rotations", [1, 2, 3])
def test_a_crash_with_the_old_generation_uncommitted_redelivers_it_then_continues(
    tmp_path: Path, rotations: int
) -> None:
    rig = Rig(tmp_path, from_start=True)
    expected: list[str] = []
    for r in range(rotations):
        rig.write_lines(f"r{r}-a", f"r{r}-b")
        expected += [f"r{r}-a", f"r{r}-b"]
        rig.poll(commit=False)
        for n in range(r, 0, -1):  # logrotate shifts older files up: .1 -> .2, ...
            os.replace(rig.logs / f"auth.log.{n}", rig.logs / f"auth.log.{n + 1}")
        rig.rotate_rename("auth.log.1")
    rig.write_lines("final")
    expected.append("final")
    rig.restart()
    assert texts(rig.drain()) == expected


def test_copytruncate_followed_by_a_rename_before_the_next_poll_loses_nothing(
    tmp_path: Path,
) -> None:
    """Regression (found by the randomised recovery test): the held descriptor was truncated and
    then its path was renamed away, so its unread lines existed only in the copy."""
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    rig.drain()
    rig.write_lines("unread-1", "unread-2")
    rig.rotate_copytruncate("auth.log.1")  # the copy holds the unread lines
    os.replace(rig.logs / "auth.log.1", rig.logs / "auth.log.2")  # logrotate shifts it up
    rig.rotate_rename("auth.log.1")  # then the (now empty) file is renamed as well
    rig.write_lines("fresh")
    assert texts(rig.drain()) == ["unread-1", "unread-2", "fresh"]
