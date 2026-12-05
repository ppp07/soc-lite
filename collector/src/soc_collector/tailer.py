"""Incremental log tailing with rotation handling and a crash-safe commit protocol.

How progress works
------------------
``poll()`` returns complete lines with their origin (generation id and byte offset); the caller
processes them and then calls ``commit(position)`` for the last line it fully handled. Only
``commit`` advances the persisted checkpoint, and only to a position the tailer actually read. A
crash between ``poll`` and ``commit`` therefore re-delivers the uncommitted lines with identical
origins (identical fingerprints), which the backend de-duplicates: at-least-once delivery.

Generations
-----------
A *generation* is one lifetime of a file's content, named by a random id that is persisted
*before* any line of it is read (write-ahead), so a replay always reuses the same id. A new
generation starts when the file at the path is a different file (rename rotation, replacement),
is shorter than what was read (copytruncate), or its content no longer matches the head and
anchor hashes recorded for the committed position (rewritten in place, inode reuse). Those
hashes are computed from the bytes actually consumed at read time, so a rewrite between a read
and its commit cannot be mistaken for the original.

Nothing is skipped silently at a transition: unread data of the old generation is drained first,
from the held file descriptor (online rotation) or from a rotated sibling found by inode or
by content (restart, copytruncate). The new generation is persisted only after every line of the
old one is committed. Where data cannot be recovered a ``ROTATION_GAP`` notice says so.
"""

import contextlib
import hashlib
import os
import secrets
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import PurePosixPath

from soc_collector.fsutil import SourceError, SourceProblem, open_regular
from soc_collector.mapping import LineOrigin
from soc_collector.regex import ascii_regex
from soc_collector.state import MAX_ANCHOR, MAX_HEAD, CheckpointStore, SourceState

CHUNK = 64 * 1024
MAX_LINE_BYTES = CHUNK  # a line with no newline in this many bytes is cut and the rest skipped
MAX_IN_FLIGHT = 50_000  # uncommitted lines held before reading pauses (backpressure)
MAX_CANDIDATES = 64
# logrotate naming only: ``auth.log.1`` (sequence) or ``auth.log-20261203`` / ``auth.log.20261203``
# (dateext), optionally compressed. Anything else (``auth.log.bak``) is never treated as a log.
_SUFFIX = ascii_regex(
    r"(?:\.(?P<seq>\d{1,3})|[-.](?P<date>\d{8,14}))(?P<z>\.(?:gz|bz2|xz|zst|lz4|lzma|z|zip))?"
)


class NoticeKind(StrEnum):
    """Facts about a source, for metrics and logs. Codes only: never log content."""

    STARTED_AT_END = "started_at_end"
    STARTED_AT_BEGINNING = "started_at_beginning"
    RESUMED = "resumed"
    NEW_GENERATION = "new_generation"
    ROTATED = "rotated"  # the path now holds a different file
    TRUNCATED = "truncated"  # the file became shorter than what was read
    REWRITTEN = "rewritten"  # same file, different content at the committed position
    DRAINED_ROTATED_FILE = "drained_rotated_file"
    ROTATION_GAP = "rotation_gap"  # data of the old generation could not be recovered
    OVERSIZED_LINE = "oversized_line"
    SOURCE_MISSING = "source_missing"
    SOURCE_UNREADABLE = "source_unreadable"
    SOURCE_SYMLINK_REJECTED = "source_symlink_rejected"
    SOURCE_NOT_REGULAR = "source_not_regular"
    SOURCE_IO_ERROR = "source_io_error"


_PROBLEM_NOTICE = {
    SourceProblem.MISSING: NoticeKind.SOURCE_MISSING,
    SourceProblem.DENIED: NoticeKind.SOURCE_UNREADABLE,
    SourceProblem.SYMLINK: NoticeKind.SOURCE_SYMLINK_REJECTED,
    SourceProblem.NOT_REGULAR: NoticeKind.SOURCE_NOT_REGULAR,
    SourceProblem.IO: NoticeKind.SOURCE_IO_ERROR,
}


@dataclass(frozen=True, slots=True)
class Notice:
    kind: NoticeKind
    source: str


@dataclass(frozen=True, slots=True)
class Position:
    """A point in a generation's byte stream; what ``commit`` accepts."""

    generation_id: str
    offset: int


@dataclass(frozen=True, slots=True)
class TailedLine:
    text: str
    origin: LineOrigin  # generation and byte offset of the line start: the fingerprint input
    end: Position  # pass to commit() once this line (and all before it) is fully handled
    reference: datetime  # anchors year inference for legacy timestamps (see parse_legacy)
    truncated: bool = False  # the line exceeded MAX_LINE_BYTES and was cut


@dataclass(frozen=True, slots=True)
class PollResult:
    lines: list[TailedLine]
    notices: list[Notice]


@dataclass(slots=True)
class _Mark:
    """Hashes of the consumed bytes around one line end, kept until that line is committed."""

    head_len: int
    head_sha256: str
    anchor_len: int
    anchor_sha256: str


@dataclass(slots=True)
class _Drain:
    """The old generation being finished before the next one starts."""

    fd: int | None  # None: nothing left to read, only waiting for the commit
    gen: str
    end: int | None = None  # offset after the last line, once the file has been read to its end


@dataclass(slots=True)
class _Budget:
    lines: int
    bytes: int


class _Transient(Exception):
    """An I/O error that may pass; the tailer retries on the next poll."""


class _Attach(StrEnum):
    READY = "ready"
    DRAIN = "drain"
    IDLE = "idle"


@dataclass(slots=True)
class _GenState:
    """Rolling facts about the bytes consumed so far in the current generation."""

    head: bytearray = field(default_factory=bytearray)
    recent: bytes = b""
    marks: dict[int, _Mark] = field(default_factory=dict)


def _sha(data: bytes | bytearray) -> str:
    return hashlib.sha256(data).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


class LogTailer:
    def __init__(
        self,
        path: PurePosixPath | str,
        store: CheckpointStore,
        *,
        from_start: bool = False,
        clock: Callable[[], datetime] = _now,
        max_lines: int = 1000,
        max_bytes: int = 1 << 20,
    ) -> None:
        self._path = str(path)
        self._store = store
        self._from_start = from_start
        self._clock = clock
        self._max_lines = max_lines
        self._max_bytes = max_bytes
        self._fd: int | None = None
        self._ident: tuple[int, int] | None = None
        self._gen: str | None = None
        self._pos = 0
        self._state = _GenState()
        self._drain: _Drain | None = None
        self._fresh_next = False  # the next file at the path starts a new generation at 0
        self._discard = False  # skipping the rest of an oversized line
        self._active: set[NoticeKind] = set()

    # --- introspection (tests, metrics) ------------------------------------------------------

    @property
    def generation_id(self) -> str | None:
        return self._gen

    @property
    def read_offset(self) -> int:
        return self._pos

    @property
    def active_problems(self) -> frozenset[NoticeKind]:
        """Source problems that are in effect right now (read-only; empty once recovered)."""
        return frozenset(self._active)

    @property
    def in_flight(self) -> int:
        return len(self._state.marks)

    # --- public API --------------------------------------------------------------------------

    def poll(self) -> PollResult:
        """Read what is available (bounded). Never raises for problems with the log file."""
        lines: list[TailedLine] = []
        notices: list[Notice] = []
        budget = _Budget(self._max_lines, self._max_bytes)
        try:
            self._advance(lines, notices, budget)
        except _Transient:
            self._close_live()
            self._raise_notice(NoticeKind.SOURCE_IO_ERROR, notices)
        return PollResult(lines, notices)

    def commit(self, position: Position) -> None:
        """Record that everything up to ``position`` is processed. Raises StateError if the
        checkpoint cannot be written (then nothing changed and committing again is safe)."""
        cp = self._store.get(self._path)
        if cp is None or position.generation_id != cp.generation_id:
            msg = "position does not belong to the current generation"
            raise ValueError(msg)
        if position.offset <= cp.offset:
            return  # already committed: commits are idempotent and monotonic
        mark = self._state.marks.get(position.offset)
        if position.generation_id != self._gen or mark is None:
            msg = "position was not produced by this tailer's reads"
            raise ValueError(msg)
        self._store.put(
            self._path,
            SourceState(
                cp.generation_id,
                cp.dev,
                cp.ino,
                position.offset,
                mark.head_len,
                mark.head_sha256,
                mark.anchor_len,
                mark.anchor_sha256,
            ),
        )
        marks = self._state.marks
        for offset in [o for o in marks if o <= position.offset]:
            del marks[offset]

    def close(self) -> None:
        self._close_live()
        if self._drain is not None and self._drain.fd is not None:
            with contextlib.suppress(OSError):
                os.close(self._drain.fd)
        self._drain = None

    # --- the state machine -------------------------------------------------------------------

    def _advance(self, lines: list[TailedLine], notices: list[Notice], budget: _Budget) -> None:
        for _ in range(MAX_CANDIDATES + 4):  # a chain of rotated files; bounded, never a spin
            if self._drain is not None:
                if not self._service_drain(lines, notices, budget):
                    return
                continue  # that file is finished: the next sibling (a new drain) or the live path
            if self._fd is None:
                outcome = self._attach(notices)
                if outcome is _Attach.IDLE:
                    return
                if outcome is _Attach.DRAIN:
                    continue
            elif not self._verify_live(notices):
                continue
            if self._fd is not None and len(self._state.marks) < MAX_IN_FLIGHT:
                self._read(self._fd, lines, notices, budget, final=False)
            return

    def _attach(self, notices: list[Notice]) -> _Attach:
        try:
            fd, info = open_regular(self._path)
        except SourceError as exc:
            self._raise_notice(_PROBLEM_NOTICE[exc.problem], notices)
            if exc.problem is SourceProblem.MISSING:
                return self._attach_missing(notices)
            return _Attach.IDLE
        self._clear_problems()
        ident = (info.st_dev, info.st_ino)
        cp = self._store.get(self._path)
        owned = True  # until an owner (self, or a drain) takes over the descriptor
        try:
            if self._fresh_next:  # the previous generation is finished: all of this is new
                self._begin_generation(fd, info, 0, notices, NoticeKind.NEW_GENERATION)
                owned = False
                return _Attach.READY
            if cp is None:
                if self._from_start:
                    self._begin_generation(fd, info, 0, notices, NoticeKind.STARTED_AT_BEGINNING)
                else:
                    offset = self._eof_boundary(fd, info.st_size)
                    self._begin_generation(fd, info, offset, notices, NoticeKind.STARTED_AT_END)
                owned = False
                return _Attach.READY
            if (cp.dev, cp.ino) == ident and self._identity_ok(fd, info.st_size, cp):
                self._adopt(fd, ident, cp)
                owned = False
                notices.append(Notice(NoticeKind.RESUMED, self._path))
                return _Attach.READY
            # The checkpointed generation is not (only) the file at the path any more.
            same_file = (cp.dev, cp.ino) == ident
            notices.append(
                Notice(NoticeKind.TRUNCATED if same_file else NoticeKind.ROTATED, self._path)
            )
            found = self._find_generation_file(cp)
            if found is not None:
                os.close(fd)  # the live file is opened afresh once the old generation is done
                owned = False
                self._start_drain(found, cp, keep_state=False)
                return _Attach.DRAIN
            notices.append(Notice(NoticeKind.ROTATION_GAP, self._path))
            self._begin_generation(fd, info, 0, notices, NoticeKind.NEW_GENERATION)
            owned = False
            return _Attach.READY
        finally:
            if owned:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def _attach_missing(self, notices: list[Notice]) -> _Attach:
        cp = self._store.get(self._path)
        if cp is None:
            self._fresh_next = True  # a file that appears later is entirely new content
            return _Attach.IDLE
        found = self._find_generation_file(cp)  # rotated away while we were not running
        if found is None:
            return _Attach.IDLE  # keep the checkpoint; judge the file when it appears
        notices.append(Notice(NoticeKind.ROTATED, self._path))
        self._start_drain(found, cp, keep_state=False)
        return _Attach.DRAIN

    def _verify_live(self, notices: list[Notice]) -> bool:
        """True if the open file is still the checkpointed generation and may be read."""
        fd, ident = self._fd, self._ident
        if fd is None or ident is None:
            return False
        try:
            path_info: os.stat_result | None = os.stat(self._path, follow_symlinks=False)
        except FileNotFoundError:
            path_info = None
        except OSError:
            raise _Transient from None
        if path_info is not None and stat.S_ISLNK(path_info.st_mode):
            self._raise_notice(NoticeKind.SOURCE_SYMLINK_REJECTED, notices)  # never followed
            path_info = None
        elif path_info is None:
            self._raise_notice(NoticeKind.SOURCE_MISSING, notices)  # keep reading what we hold
        else:
            self._clear_problems()
        try:
            size = os.fstat(fd).st_size
        except OSError:
            raise _Transient from None
        cp = self._store.get(self._path)
        damaged: NoticeKind | None = None
        if size < self._pos:
            damaged = NoticeKind.TRUNCATED
        elif cp is not None and not self._identity_ok(fd, size, cp):
            damaged = NoticeKind.REWRITTEN
        if path_info is not None and (path_info.st_dev, path_info.st_ino) != ident:
            notices.append(Notice(NoticeKind.ROTATED, self._path))
            if damaged is None:
                self._drain = _Drain(fd=fd, gen=self._gen or "")
                self._fd = self._ident = None
                self._fresh_next = True
                return False
            # Rotated AND the held file was truncated first (copytruncate, then a rename): its
            # unread lines now live in a copy, not in the descriptor.
        if damaged is not None:
            return self._rewritten(damaged, notices)
        return True

    def _rewritten(self, kind: NoticeKind, notices: list[Notice]) -> bool:
        """The live file was truncated or rewritten in place (copytruncate and friends)."""
        notices.append(Notice(kind, self._path))
        cp = self._store.get(self._path)
        found = self._find_generation_file(cp) if cp is not None else None
        self._close_live()
        if found is not None and cp is not None:
            self._start_drain(found, cp, start=self._pos, keep_state=True)
        else:
            notices.append(Notice(NoticeKind.ROTATION_GAP, self._path))
            self._drain = _Drain(fd=None, gen=self._gen or "")  # only wait for the commit
            self._fresh_next = True
        return False

    def _service_drain(
        self, lines: list[TailedLine], notices: list[Notice], budget: _Budget
    ) -> bool:
        """Advance the draining file. True when it is finished and the state moved on."""
        drain = self._drain
        if drain is None:
            return False
        if drain.fd is not None and drain.end is None:
            if not self._read(drain.fd, lines, notices, budget, final=True):
                return False  # budget used up; continue next poll
            drain.end = self._pos
        if drain.end is None:
            drain.end = self._pos
        cp = self._store.get(self._path)
        if cp is None or cp.generation_id != drain.gen or cp.offset < drain.end:
            return False  # every line of the old generation must be committed first
        finished: os.stat_result | None = None
        if drain.fd is not None:
            with contextlib.suppress(OSError):
                finished = os.fstat(drain.fd)
            with contextlib.suppress(OSError):
                os.close(drain.fd)
            notices.append(Notice(NoticeKind.DRAINED_ROTATED_FILE, self._path))
        self._drain = None
        self._gen = None
        self._state = _GenState()
        if finished is not None:
            nxt = self._next_sibling(finished, notices)
            if nxt is not None:
                self._begin_sibling_generation(nxt, notices)
        return True

    def _siblings(self) -> list[tuple[str, int, bool]]:
        """(name, age order, compressed) of logrotate-named siblings; order is larger = newer."""
        parent, base = os.path.split(self._path)
        found: list[tuple[str, int, bool]] = []
        try:
            with os.scandir(parent or ".") as scan:
                for entry in scan:
                    if entry.name == base or not entry.name.startswith(base):
                        continue
                    match = _SUFFIX.fullmatch(entry.name[len(base) :])
                    if match is None:
                        continue
                    order = -int(match["seq"]) if match["seq"] is not None else int(match["date"])
                    found.append((entry.name, order, match["z"] is not None))
        except OSError:
            return []
        return sorted(found)[:MAX_CANDIDATES]

    def _next_sibling(
        self, finished: os.stat_result, notices: list[Notice]
    ) -> tuple[int, os.stat_result] | None:
        """The oldest rotated sibling written after ``finished``: a generation we never opened
        (the collector was down across two rotations, or two happened between polls). Reading
        it before the live file is what keeps the middle one from being skipped silently."""
        parent = os.path.dirname(self._path)
        newer: list[tuple[int, int, str]] = []
        compressed_newer = False
        for name, order, compressed in self._siblings():
            full = os.path.join(parent, name)
            try:
                info = os.stat(full, follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_mtime_ns <= finished.st_mtime_ns:
                continue
            if (info.st_dev, info.st_ino) == (finished.st_dev, finished.st_ino):
                continue
            if compressed:
                compressed_newer = True  # newer data that exists only compressed: unreadable here
            else:
                newer.append((info.st_mtime_ns, order, full))
        if compressed_newer:
            notices.append(Notice(NoticeKind.ROTATION_GAP, self._path))
        for _, _, full in sorted(newer):
            try:
                return open_regular(full)
            except SourceError:
                continue
        return None

    def _begin_sibling_generation(
        self, found: tuple[int, os.stat_result], notices: list[Notice]
    ) -> None:
        """Start reading a whole rotated file as its own generation (persisted first)."""
        fd, info = found
        generation = secrets.token_hex(16)
        try:
            self._store.put(
                self._path, SourceState(generation, info.st_dev, info.st_ino, 0)
            )  # write-ahead
            self._init_gen_state(fd, 0)
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        self._gen, self._pos = generation, 0
        self._discard = False
        self._drain = _Drain(fd=fd, gen=generation)
        self._fresh_next = True
        notices.append(Notice(NoticeKind.NEW_GENERATION, self._path))

    def _start_drain(
        self,
        found: tuple[int, os.stat_result],
        cp: SourceState,
        *,
        keep_state: bool,
        start: int = -1,
    ) -> None:
        """Finish the checkpointed generation from ``found`` before the next one begins.

        ``keep_state`` continues the in-memory generation (rolling hashes and the commit marks
        of lines already handed out); otherwise it is rebuilt from the file at the committed
        offset, as after a restart."""
        fd, info = found
        offset = cp.offset if start < 0 else start
        try:
            if (cp.dev, cp.ino) != (info.st_dev, info.st_ino):
                # Same content, new home (a copytruncate copy): record where a restart finds it.
                self._store.put(
                    self._path,
                    SourceState(
                        cp.generation_id, info.st_dev, info.st_ino, cp.offset,
                        cp.head_len, cp.head_sha256, cp.anchor_len, cp.anchor_sha256,
                    ),
                )  # fmt: skip
            if not keep_state:
                self._init_gen_state(fd, offset)
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        self._gen = cp.generation_id
        self._pos = offset
        self._discard = False
        self._drain = _Drain(fd=fd, gen=cp.generation_id)
        self._fresh_next = True

    # --- generations -------------------------------------------------------------------------

    def _begin_generation(
        self,
        fd: int,
        info: os.stat_result,
        offset: int,
        notices: list[Notice],
        kind: NoticeKind,
    ) -> None:
        generation = secrets.token_hex(16)
        self._init_gen_state(fd, offset)
        head, recent = self._state.head, self._state.recent
        self._store.put(  # write-ahead: persisted before a single line of it is read
            self._path,
            SourceState(
                generation,
                info.st_dev,
                info.st_ino,
                offset,
                len(head),
                _sha(head) if head else "",
                len(recent),
                _sha(recent) if recent else "",
            ),
        )
        self._fd, self._ident = fd, (info.st_dev, info.st_ino)
        self._gen, self._pos = generation, offset
        self._fresh_next = False
        self._discard = False
        notices.append(Notice(kind, self._path))

    def _adopt(self, fd: int, ident: tuple[int, int], cp: SourceState) -> None:
        self._init_gen_state(fd, cp.offset)
        self._fd, self._ident = fd, ident
        self._gen, self._pos = cp.generation_id, cp.offset
        self._fresh_next = False
        self._discard = False

    def _init_gen_state(self, fd: int, offset: int) -> None:
        """Load the rolling head/anchor facts for a generation positioned at ``offset``."""
        try:
            head = os.pread(fd, min(MAX_HEAD, offset), 0) if offset else b""
            anchor_len = min(MAX_ANCHOR, offset)
            recent = os.pread(fd, anchor_len, offset - anchor_len) if anchor_len else b""
        except OSError:
            raise _Transient from None
        self._state = _GenState(bytearray(head), recent)

    def _eof_boundary(self, fd: int, size: int) -> int:
        """Where to start 'at the end': just after the last complete line, so a line still
        being written is read whole when it completes instead of as a fragment."""
        window = min(size, CHUNK)
        if window == 0:
            return 0
        try:
            tail = os.pread(fd, window, size - window)
        except OSError:
            raise _Transient from None
        newline = tail.rfind(b"\n")
        if newline >= 0:
            return size - window + newline + 1
        return 0 if size <= CHUNK else size

    def _identity_ok(self, fd: int, size: int, cp: SourceState) -> bool:
        """Is this file's content the checkpointed generation up to the committed offset?"""
        if size < cp.offset:
            return False
        try:
            if cp.head_len:
                head = os.pread(fd, cp.head_len, 0)
                if len(head) != cp.head_len or _sha(head) != cp.head_sha256:
                    return False
            if cp.anchor_len:
                anchor = os.pread(fd, cp.anchor_len, cp.offset - cp.anchor_len)
                if len(anchor) != cp.anchor_len or _sha(anchor) != cp.anchor_sha256:
                    return False
        except OSError:
            raise _Transient from None
        return True

    def _find_generation_file(self, cp: SourceState) -> tuple[int, os.stat_result] | None:
        """A rotated sibling holding the checkpointed generation: the same inode (rename
        rotation) or the same content up to the committed offset (a copytruncate copy)."""
        parent = os.path.dirname(self._path)
        names = [name for name, _, compressed in self._siblings() if not compressed]
        content_ok = cp.head_len > 0 and cp.anchor_len > 0  # else content proves nothing
        for name in names:
            try:
                fd, info = open_regular(os.path.join(parent, name))
            except SourceError:
                continue
            same_inode = (info.st_dev, info.st_ino) == (cp.dev, cp.ino)
            try:
                if (same_inode or content_ok) and self._identity_ok(fd, info.st_size, cp):
                    return fd, info
            except _Transient:
                pass
            os.close(fd)
        return None

    # --- reading -----------------------------------------------------------------------------

    def _read(
        self,
        fd: int,
        lines: list[TailedLine],
        notices: list[Notice],
        budget: _Budget,
        *,
        final: bool,
    ) -> bool:
        """Read complete lines from ``self._pos``. Returns True when the end of the file was
        reached. With ``final`` (a rotated file, nothing more will be written) a trailing
        partial line is delivered too."""
        gen = self._gen
        if gen is None:
            return False
        pending: list[tuple[bytes, int, int, bool]] = []  # (raw, start, end, truncated)
        eof = False
        while budget.lines > 0 and budget.bytes > 0 and len(self._state.marks) < MAX_IN_FLIGHT:
            try:
                chunk = os.pread(fd, CHUNK, self._pos)
            except OSError:
                raise _Transient from None
            if not chunk:
                eof = True
                break
            if self._discard:
                newline = chunk.find(b"\n")
                skipped = len(chunk) if newline < 0 else newline + 1
                self._consume(chunk[:skipped])
                budget.bytes -= skipped
                self._discard = newline < 0
                continue
            consumed = 0
            while budget.lines > 0:
                newline = chunk.find(b"\n", consumed)
                if newline < 0:
                    break
                start = self._pos
                pending.append(
                    (chunk[consumed:newline], start, start + newline + 1 - consumed, False)
                )
                self._consume(chunk[consumed : newline + 1])
                self._mark(pending[-1][2])
                budget.lines -= 1
                consumed = newline + 1
            if consumed:
                budget.bytes -= consumed
                chunk = b""  # the tail is re-read next time; nothing more from this chunk
                continue
            if len(chunk) >= MAX_LINE_BYTES:  # no newline in 64 KiB: cut it, skip the rest
                start = self._pos
                self._consume(chunk)
                pending.append((chunk, start, start + len(chunk), True))
                self._mark(start + len(chunk))
                self._discard = True
                budget.lines -= 1
                budget.bytes -= len(chunk)
                notices.append(Notice(NoticeKind.OVERSIZED_LINE, self._path))
                continue
            if final:  # the last, unterminated line of a rotated file
                start = self._pos
                self._consume(chunk)
                pending.append((chunk, start, start + len(chunk), False))
                self._mark(start + len(chunk))
                budget.lines -= 1
                budget.bytes -= len(chunk)
                continue
            eof = True  # a partial line at the live end: wait for the writer to finish it
            break
        if pending:
            lines.extend(self._build(fd, gen, pending))
        return eof

    def _consume(self, data: bytes) -> None:
        """Account for bytes processed: advance the position and the rolling hashes' inputs."""
        state = self._state
        room = MAX_HEAD - len(state.head)
        if room > 0 and self._pos == len(state.head):
            state.head += data[:room]
        state.recent = (state.recent + data)[-MAX_ANCHOR:]
        self._pos += len(data)

    def _mark(self, end: int) -> None:
        state = self._state
        state.marks[end] = _Mark(
            len(state.head), _sha(state.head) if state.head else "",
            len(state.recent), _sha(state.recent) if state.recent else "",
        )  # fmt: skip

    def _build(
        self, fd: int, gen: str, pending: list[tuple[bytes, int, int, bool]]
    ) -> list[TailedLine]:
        now = self._clock()
        try:
            modified = datetime.fromtimestamp(os.fstat(fd).st_mtime, UTC)
        except (OSError, OverflowError, ValueError):
            modified = now
        reference = min(modified, now)  # the file cannot have been written in the future
        return [
            TailedLine(
                text=raw.rstrip(b"\r").decode("utf-8", errors="replace"),
                origin=LineOrigin(gen, start),
                end=Position(gen, end),
                reference=reference,
                truncated=truncated,
            )
            for raw, start, end, truncated in pending
        ]

    # --- bookkeeping -------------------------------------------------------------------------

    def _close_live(self) -> None:
        if self._fd is not None:
            with contextlib.suppress(OSError):
                os.close(self._fd)
        self._fd = self._ident = None

    def _raise_notice(self, kind: NoticeKind, notices: list[Notice]) -> None:
        """Level-triggered conditions are reported once, when they begin."""
        if kind not in self._active:
            self._active.add(kind)
            notices.append(Notice(kind, self._path))

    def _clear_problems(self) -> None:
        self._active.clear()
