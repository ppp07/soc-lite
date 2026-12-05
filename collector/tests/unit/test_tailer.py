"""Tailing: incremental reads, partial lines, restart, origin, reference time, hostile files."""

import os
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

import pytest

from soc_collector.mapping import fingerprint
from soc_collector.parsers import LineParser, Parsed
from soc_collector.state import CheckpointStore
from soc_collector.tailer import (
    CHUNK,
    MAX_LINE_BYTES,
    LogTailer,
    NoticeKind,
    Position,
)
from tests.rig import Rig, texts

NOW = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
needs_owner = pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file permissions")


# --- initial and incremental reads -------------------------------------------------------------


def test_the_first_run_starts_at_the_end_by_default(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.write_lines("old1", "old2")
    assert rig.drain() == []
    assert NoticeKind.STARTED_AT_END in rig.kinds()
    rig.write_lines("new1")
    assert texts(rig.drain()) == ["new1"]


def test_from_start_reads_the_whole_existing_file(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("old1", "old2")
    assert texts(rig.drain()) == ["old1", "old2"]
    assert NoticeKind.STARTED_AT_BEGINNING in rig.kinds()


def test_a_file_that_appears_after_the_first_start_is_read_from_its_beginning(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path)
    assert rig.drain() == []  # path missing: nothing to read yet
    assert NoticeKind.SOURCE_MISSING in rig.kinds()
    rig.write_lines("first", "second")
    assert texts(rig.drain()) == ["first", "second"]


def test_incremental_reads_return_only_new_lines_in_order(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    seen: list[str] = []
    for batch in (["a", "b"], ["c"], [], ["d", "e", "f"]):
        rig.write_lines(*batch)
        seen += texts(rig.drain())
    assert seen == ["a", "b", "c", "d", "e", "f"]


def test_origins_are_unique_stable_byte_offsets(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("same", "same", "héllo")
    lines = rig.drain()
    assert [line.origin.offset for line in lines] == [0, 5, 10]  # utf-8 counted in bytes
    assert len({line.origin.generation_id for line in lines}) == 1
    host = rig.store.host_id
    assert len({fingerprint(host, line.origin) for line in lines}) == 3  # identical text differs
    assert lines[-1].end.offset == os.path.getsize(rig.log)


def test_crlf_and_blank_lines_are_handled(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.append(b"one\r\n\ntwo\n")
    assert texts(rig.drain()) == ["one", "", "two"]


def test_invalid_utf8_is_replaced_not_fatal(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.append(b"bad \xff\xfe byte\nok\n")
    out = texts(rig.drain())
    assert out[1] == "ok"
    assert "\xff" not in out[0]
    assert out[0].startswith("bad ")


def test_nul_bytes_do_not_confuse_line_splitting(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.append(b"a\x00b\nc\n")
    assert len(rig.drain()) == 2


# --- bounded memory ----------------------------------------------------------------------------


def test_a_poll_is_bounded_by_max_lines(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True, max_lines=10)
    rig.write_lines(*(f"line{i}" for i in range(95)))
    sizes = []
    while True:
        lines = rig.poll()
        if not lines:
            break
        sizes.append(len(lines))
    assert max(sizes) <= 10
    assert sum(sizes) == 95


def test_a_poll_is_bounded_by_max_bytes(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True, max_bytes=2000)
    rig.write_lines(*("x" * 999 for _ in range(400)))
    first = rig.poll()
    assert 0 < len(first) < 400
    assert sum(len(line.text) + 1 for line in first) <= 2000 + CHUNK  # one chunk of slack


def test_a_huge_file_is_never_loaded_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = Rig(tmp_path, from_start=True, max_lines=500)
    rig.write_lines(*(f"line {i:07d}" for i in range(20000)))
    reads: list[int] = []
    real = os.pread

    def spy(fd: int, size: int, offset: int) -> bytes:
        reads.append(size)
        return real(fd, size, offset)

    monkeypatch.setattr(os, "pread", spy)
    total = len(rig.drain())
    assert total == 20000
    assert max(reads) <= CHUNK


def test_backpressure_stops_reading_while_nothing_is_committed(tmp_path: Path) -> None:
    from soc_collector import tailer

    rig = Rig(tmp_path, from_start=True, max_lines=100)
    rig.write_lines(*(f"l{i}" for i in range(300)))
    first = rig.poll(commit=False)
    assert first
    cap = 150
    original = tailer.MAX_IN_FLIGHT
    tailer.MAX_IN_FLIGHT = cap
    try:
        held = list(first)
        for _ in range(10):
            held += rig.poll(commit=False)
        assert len(held) <= cap + 100
        assert rig.tailer.in_flight <= cap + 100
    finally:
        tailer.MAX_IN_FLIGHT = original
    rig.tailer.commit(held[-1].end)
    rest = rig.drain()
    assert len(held) + len(rest) == 300


def test_an_oversized_line_is_cut_flagged_and_the_next_line_is_intact(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.append(b"A" * (MAX_LINE_BYTES * 3) + b"\nnext\n")
    lines = rig.drain()
    assert [line.truncated for line in lines] == [True, False]
    assert len(lines[0].text) <= MAX_LINE_BYTES
    assert lines[1].text == "next"
    assert NoticeKind.OVERSIZED_LINE in rig.kinds()


def test_an_oversized_line_without_newline_does_not_grow_memory(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.append(b"B" * (MAX_LINE_BYTES * 5))
    for _ in range(3):
        rig.poll()
    rig.append(b"B" * 100 + b"\nafter\n")
    assert texts(rig.drain())[-1] == "after"


# --- partial lines -----------------------------------------------------------------------------


def test_a_partial_line_is_held_until_its_newline_arrives(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.append("complete\npart")
    assert texts(rig.drain()) == ["complete"]
    rig.append("ial")
    assert rig.drain() == []  # still no newline
    rig.append("ly done\n")
    lines = rig.drain()
    assert texts(lines) == ["partially done"]
    assert lines[0].origin.offset == len("complete\n")  # origin is where the line starts


def test_a_line_split_in_the_middle_of_a_utf8_character(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    encoded = "naïve\n".encode()
    rig.append(encoded[:3])
    assert rig.drain() == []
    rig.append(encoded[3:])
    assert texts(rig.drain()) == ["naïve"]


def test_a_line_split_across_a_chunk_boundary(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    filler = "f" * (CHUNK - 10)
    rig.write_lines(filler, "y" * 40, "z")
    out = texts(rig.drain())
    assert out == [filler, "y" * 40, "z"]


def test_a_partial_line_survives_a_restart_and_is_not_duplicated(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.append("one\ntwo-par")
    assert texts(rig.drain()) == ["one"]
    rig.restart()
    rig.append("tial\nthree\n")
    assert texts(rig.drain()) == ["two-partial", "three"]


def test_a_partial_line_is_never_committed_past(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.append("done\nhalf")
    rig.drain()
    stored = rig.store.get(rig.key)
    assert stored is not None
    assert stored.offset == len("done\n")


# --- restart from a checkpoint -----------------------------------------------------------------


def test_restart_resumes_exactly_after_the_last_committed_line(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b", "c")
    rig.drain()
    rig.restart()
    assert rig.drain() == []
    assert NoticeKind.RESUMED in rig.kinds()
    rig.write_lines("d")
    assert texts(rig.drain()) == ["d"]


def test_restart_with_a_resume_state_ignores_from_start(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.from_start = False
    rig.restart()
    rig.write_lines("b")
    assert texts(rig.drain()) == ["b"]  # --from-start is a first-run policy only


def test_lines_written_while_the_collector_was_down_are_collected(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    rig.write_lines("while", "down")
    rig.open()
    assert texts(rig.drain()) == ["while", "down"]


def test_uncommitted_lines_are_redelivered_after_a_restart(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b", "c")
    first = rig.poll(commit=False)
    assert texts(first) == ["a", "b", "c"]
    rig.restart()  # crash before anything was acknowledged
    again = rig.drain()
    assert texts(again) == ["a", "b", "c"]
    assert [x.origin for x in first] == [x.origin for x in again]  # identical fingerprints


def test_a_partial_commit_redelivers_only_the_remainder(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b", "c", "d")
    lines = rig.poll(commit=False)
    rig.tailer.commit(lines[1].end)  # a and b acknowledged
    rig.restart()
    assert texts(rig.drain()) == ["c", "d"]


def test_commit_is_monotonic_and_rejects_foreign_positions(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b", "c")
    lines = rig.poll(commit=False)
    rig.tailer.commit(lines[2].end)
    rig.tailer.commit(lines[0].end)  # an older acknowledgement must not move it back
    stored = rig.store.get(rig.key)
    assert stored is not None
    assert stored.offset == lines[2].end.offset
    with pytest.raises(ValueError, match="generation"):
        rig.tailer.commit(Position("f" * 32, 10**6))  # not a position this tailer ever returned
    stored = rig.store.get(rig.key)
    assert stored is not None
    assert stored.offset == lines[2].end.offset


def test_commit_can_never_pass_what_was_read(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    lines = rig.poll(commit=False)
    gen = lines[0].end.generation_id
    with pytest.raises(ValueError, match="not produced"):
        rig.tailer.commit(Position(gen, lines[-1].end.offset + 500))  # beyond anything read
    with pytest.raises(ValueError, match="not produced"):
        rig.tailer.commit(Position(gen, 3))  # inside a line: not a line boundary
    stored = rig.store.get(rig.key)
    assert stored is not None
    assert stored.offset == 0  # nothing was committed


# --- reference time for legacy timestamps ------------------------------------------------------


def test_each_line_carries_the_file_mtime_as_reference_not_the_clock(tmp_path: Path) -> None:
    clock_now = NOW
    rig = Rig(tmp_path, from_start=True, clock=lambda: clock_now)
    rig.write_lines("Dec  3 10:00:00 host sshd[1]: x")
    old = datetime(2025, 12, 31, 23, 59, 0, tzinfo=UTC).timestamp()
    os.utime(rig.log, (old, old))
    (line,) = rig.drain()
    assert line.reference == datetime.fromtimestamp(old, UTC)


def test_the_reference_never_exceeds_the_current_clock(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True, clock=lambda: NOW)
    rig.write_lines("x")
    future = datetime(2030, 1, 1, tzinfo=UTC).timestamp()
    os.utime(rig.log, (future, future))
    (line,) = rig.drain()
    assert line.reference == NOW


def test_an_old_entry_is_parsed_with_the_year_it_was_written_in(tmp_path: Path) -> None:
    """A December line read long afterwards must not become a December in the wrong year."""
    parser = LineParser(UTC, clock=lambda: datetime(2027, 3, 1, tzinfo=UTC))
    rig = Rig(tmp_path, from_start=True, clock=lambda: datetime(2027, 3, 1, tzinfo=UTC))
    rig.write_lines(
        "Dec 24 09:15:00 host sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2"
    )
    mtime = datetime(2025, 12, 24, 23, 0, tzinfo=UTC).timestamp()
    os.utime(rig.log, (mtime, mtime))
    (line,) = rig.drain()
    wrong = parser.parse(line.text)  # without a reference, "now" is March 2027
    right = parser.parse(line.text, reference=line.reference)
    assert isinstance(right, Parsed)
    assert right.record.timestamp == datetime(2025, 12, 24, 9, 15, tzinfo=UTC)
    assert not isinstance(wrong, Parsed) or wrong.record.timestamp.year == 2026


# --- hostile and failing filesystems -----------------------------------------------------------


def test_a_symlink_at_the_log_path_is_refused(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRETCONTENT\n")
    rig.log.symlink_to(secret)
    assert rig.drain() == []
    assert NoticeKind.SOURCE_SYMLINK_REJECTED in rig.kinds()


def test_a_symlink_swapped_in_mid_run_is_never_followed(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("real1")
    assert texts(rig.drain()) == ["real1"]
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRETCONTENT\nmore\n")
    rig.log.unlink()
    rig.log.symlink_to(secret)
    assert all("SECRET" not in t for t in texts(rig.drain()))
    assert NoticeKind.SOURCE_SYMLINK_REJECTED in rig.kinds()


def test_a_directory_at_the_log_path_is_refused(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.log.mkdir()
    assert rig.drain() == []
    assert NoticeKind.SOURCE_NOT_REGULAR in rig.kinds()


def test_a_fifo_at_the_log_path_neither_hangs_nor_is_read(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    os.mkfifo(rig.log)
    assert rig.drain() == []
    assert NoticeKind.SOURCE_NOT_REGULAR in rig.kinds()


@needs_owner
def test_an_unreadable_file_is_reported_and_recovers_when_readable(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.log.chmod(0)
    assert rig.drain() == []
    assert NoticeKind.SOURCE_UNREADABLE in rig.kinds()
    rig.log.chmod(0o600)
    assert texts(rig.drain()) == ["a"]


def test_a_file_that_disappears_is_reported_and_picked_up_again(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.log.unlink()
    assert rig.drain() == []
    assert NoticeKind.SOURCE_MISSING in rig.kinds()
    rig.write_lines("reborn")
    assert texts(rig.drain()) == ["reborn"]


def test_a_missing_directory_is_reported_not_raised(tmp_path: Path) -> None:
    store = CheckpointStore.open(tmp_path / "s", [PurePosixPath(tmp_path / "nope" / "auth.log")])
    tailer = LogTailer(tmp_path / "nope" / "auth.log", store)  # type: ignore[arg-type]
    result = tailer.poll()
    assert [n.kind for n in result.notices] == [NoticeKind.SOURCE_MISSING]
    tailer.close()
    store.close()


def test_a_read_error_mid_run_is_contained(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.write_lines("b")

    def failing(fd: int, size: int, offset: int) -> bytes:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(os, "pread", failing)
    assert rig.poll() == []
    assert NoticeKind.SOURCE_IO_ERROR in rig.kinds()
    monkeypatch.undo()
    assert texts(rig.drain()) == ["b"]  # nothing lost, nothing duplicated


def test_notices_and_errors_never_contain_log_content(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("password=TOPSECRET api_key=SECRETKEY")
    rig.append(b"X" * (MAX_LINE_BYTES * 2) + b"\n")
    rig.drain()
    rig.log.unlink()
    rig.log.symlink_to(tmp_path / "elsewhere")
    rig.drain()
    blob = repr(rig.notices)
    assert "TOPSECRET" not in blob
    assert "SECRETKEY" not in blob
    assert "XXXX" not in blob


def test_close_is_idempotent_and_releases_the_file(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.tailer.close()
    rig.tailer.close()
    rig.store.close()


# --- first-run start position ------------------------------------------------------------------


def test_starting_at_the_end_does_not_split_a_line_that_is_still_being_written(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path)
    rig.append("old complete\nhalf-writ")
    assert rig.drain() == []
    rig.append("ten line\nnext\n")
    assert texts(rig.drain()) == ["half-written line", "next"]  # whole, not a fragment


def test_starting_at_the_end_of_a_huge_unterminated_file_skips_it_bounded(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.append(b"z" * (CHUNK * 3))
    assert rig.drain() == []
    rig.append(b"tail\nnext\n")
    assert texts(rig.drain())[-1] == "next"


def test_introspection_properties_track_the_read_position(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    assert rig.tailer.generation_id is None
    rig.write_lines("abc")
    rig.poll(commit=False)
    assert rig.tailer.generation_id is not None
    assert rig.tailer.read_offset == 4
    assert rig.tailer.in_flight == 1
    rig.drain()
    assert rig.tailer.in_flight == 0


def test_a_log_rotated_away_while_down_with_no_replacement_is_still_drained(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    rig.write_lines("late")
    rig.rotate_rename(create=False)
    rig.open()
    assert texts(rig.drain()) == ["late"]
    rig.write_lines("n1")
    assert texts(rig.drain()) == ["n1"]


def test_a_symlinked_sibling_is_never_followed_during_recovery(tmp_path: Path) -> None:
    rig = Rig(tmp_path, from_start=True)
    rig.write_lines("a", "b")
    rig.drain()
    rig.tailer.close()
    rig.store.close()
    secret = tmp_path / "secret"
    secret.write_bytes(b"a\nb\nSECRETCONTENT\n")
    os.unlink(rig.log)
    (rig.logs / "auth.log.1").symlink_to(secret)
    rig.log.write_bytes(b"fresh\n")
    rig.open()
    out = texts(rig.drain())
    assert all("SECRET" not in line for line in out)
    assert NoticeKind.ROTATION_GAP in rig.kinds()
