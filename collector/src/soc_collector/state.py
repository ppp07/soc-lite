"""The collector's state directory: single-instance lock, host id and atomic checkpoints.

Everything here is about not lying about progress. A checkpoint is only ever replaced
atomically (temp file, fsync, rename, directory fsync), so a crash at any instant leaves either
the previous complete checkpoint or the new complete one, never a torn file. A damaged or
foreign checkpoint is never trusted: it is moved aside and the collector falls back to its
documented first-run behaviour, with a note saying so. State owned by anyone else, or writable
by others, fails closed, because a forged checkpoint could make the collector skip data.
"""

import contextlib
import fcntl
import json
import os
import secrets
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any

from soc_collector.errors import LockHeldError, StateError
from soc_collector.regex import ascii_regex

STATE_VERSION = 1
CHECKPOINT_NAME = "checkpoint.json"
HOST_ID_NAME = "host_id"
LOCK_NAME = "lock"
MAX_STATE_BYTES = 1 << 20
MAX_HEAD = 256  # bytes hashed from the start of a generation
MAX_ANCHOR = 64  # bytes hashed immediately before the committed offset
_HEX32 = ascii_regex(r"[0-9a-f]{32}")
_HEX64 = ascii_regex(r"[0-9a-f]{64}")
_MAX_INT = 2**63


class StateNote(StrEnum):
    """What the store did on open that an operator may need to know. Counts and codes only."""

    DIR_CREATED = "dir_created"
    HOST_ID_CREATED = "host_id_created"
    HOST_ID_RESET = "host_id_reset"
    CHECKPOINT_CORRUPT_RESET = "checkpoint_corrupt_reset"
    CHECKPOINT_INCOMPATIBLE_RESET = "checkpoint_incompatible_reset"
    ENTRIES_DROPPED = "entries_dropped"
    SOURCES_PRUNED = "sources_pruned"
    TEMP_FILES_REMOVED = "temp_files_removed"


@dataclass(frozen=True, slots=True)
class SourceState:
    """Progress through one log source.

    ``offset`` is the byte offset up to which every line has been processed. ``head`` and
    ``anchor`` fingerprint the content around the start and around ``offset`` so a replaced,
    truncated or rewritten file can be told apart from the one that was being read.
    """

    generation_id: str
    dev: int
    ino: int
    offset: int
    head_len: int = 0
    head_sha256: str = ""
    anchor_len: int = 0
    anchor_sha256: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "generation_id": self.generation_id,
            "dev": self.dev,
            "ino": self.ino,
            "offset": self.offset,
            "head_len": self.head_len,
            "head_sha256": self.head_sha256,
            "anchor_len": self.anchor_len,
            "anchor_sha256": self.anchor_sha256,
        }


def _int(value: object, low: int, high: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value < high:
        return None
    return value


def parse_source_state(value: object) -> SourceState | None:
    """Strictly validate one stored entry. Anything doubtful is None (the entry is dropped)."""
    if not isinstance(value, dict):
        return None
    generation = value.get("generation_id")
    if not isinstance(generation, str) or not _HEX32.fullmatch(generation):
        return None
    dev, ino = _int(value.get("dev"), 0, 2**64), _int(value.get("ino"), 0, 2**64)
    offset = _int(value.get("offset"), 0, _MAX_INT)
    head_len = _int(value.get("head_len"), 0, MAX_HEAD + 1)
    anchor_len = _int(value.get("anchor_len"), 0, MAX_ANCHOR + 1)
    head, anchor = value.get("head_sha256"), value.get("anchor_sha256")
    if dev is None or ino is None or offset is None or head_len is None or anchor_len is None:
        return None
    if not isinstance(head, str) or not isinstance(anchor, str):
        return None
    if head_len > offset or anchor_len > offset:
        return None
    for length, digest in ((head_len, head), (anchor_len, anchor)):
        if (length == 0) != (digest == "") or (length and not _HEX64.fullmatch(digest)):
            return None
    return SourceState(generation, dev, ino, offset, head_len, head, anchor_len, anchor)


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write(directory: Path, name: str, data: bytes) -> None:
    """Replace ``directory/name`` atomically; never leaves a partial file under ``name``."""
    temp = directory / f"{name}.{os.getpid()}.tmp"
    with contextlib.suppress(FileNotFoundError):
        temp.unlink()  # leftover of an earlier crash with the same pid
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, directory / name)
        _fsync_dir(directory)
    except BaseException:
        with contextlib.suppress(OSError):
            temp.unlink()
        raise


def _read_private_file(path: Path, what: str) -> bytes | None:
    """Read a state file we own, refusing symlinks, foreign owners and others-writable modes."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        msg = f"The {what} {path} cannot be opened safely ({exc.strerror})."
        raise StateError(msg) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            msg = f"The {what} {path} is not a regular file."
            raise StateError(msg)
        if info.st_uid != os.geteuid():
            msg = f"The {what} {path} is not owned by the user running the collector."
            raise StateError(msg)
        if info.st_mode & 0o022:
            msg = f"The {what} {path} is writable by group or others."
            raise StateError(msg)
        return os.read(fd, MAX_STATE_BYTES + 1)
    finally:
        os.close(fd)


def _prepare_directory(path: Path, notes: list[StateNote]) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        try:
            os.mkdir(path, 0o700)
            os.chmod(path, 0o700)  # not subject to the umask
        except OSError as exc:
            msg = f"Cannot create the state directory {path}: {exc.strerror}."
            raise StateError(msg) from None
        notes.append(StateNote.DIR_CREATED)
        return
    except OSError as exc:
        msg = f"Cannot inspect the state directory {path}: {exc.strerror}."
        raise StateError(msg) from None
    if stat.S_ISLNK(info.st_mode):
        msg = f"The state directory {path} is a symbolic link."
        raise StateError(msg)
    if not stat.S_ISDIR(info.st_mode):
        msg = f"The state path {path} is not a directory."
        raise StateError(msg)
    if info.st_uid != os.geteuid():
        msg = f"The state directory {path} is not owned by the user running the collector."
        raise StateError(msg)
    if info.st_mode & 0o022:
        msg = f"The state directory {path} is writable by group or others."
        raise StateError(msg)


class CheckpointStore:
    """Owns the state directory for the lifetime of the process (hold it, then ``close()``)."""

    def __init__(
        self,
        directory: Path,
        lock_fd: int,
        host_id: str,
        states: dict[str, SourceState],
        notes: list[StateNote],
    ) -> None:
        self._dir = directory
        self._lock_fd: int | None = lock_fd
        self._host_id = host_id
        self._states = states
        self.notes = notes

    @classmethod
    def open(
        cls, state_dir: Path | PurePosixPath, sources: Iterable[PurePosixPath | str]
    ) -> "CheckpointStore":
        directory = Path(state_dir)
        notes: list[StateNote] = []
        _prepare_directory(directory, notes)
        lock_fd = cls._lock(directory)
        try:
            removed = cls._remove_temp_files(directory)
            if removed:
                notes.append(StateNote.TEMP_FILES_REMOVED)
            host_id = cls._load_host_id(directory, notes)
            states = cls._load_checkpoint(directory, {str(s) for s in sources}, notes)
        except BaseException:
            os.close(lock_fd)
            raise
        return cls(directory, lock_fd, host_id, states, notes)

    @staticmethod
    def _lock(directory: Path) -> int:
        try:
            fd = os.open(
                directory / LOCK_NAME, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600
            )
        except OSError as exc:
            msg = f"Cannot open the state lock in {directory}: {exc.strerror}."
            raise StateError(msg) from None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            msg = f"Another collector instance is using the state directory {directory}."
            raise LockHeldError(msg) from None
        return fd

    @staticmethod
    def _remove_temp_files(directory: Path) -> int:
        removed = 0
        for entry in directory.iterdir():
            if entry.name.endswith(".tmp") and entry.name.split(".", 1)[0] in {
                CHECKPOINT_NAME.split(".", 1)[0],
                HOST_ID_NAME,
            }:
                with contextlib.suppress(OSError):
                    entry.unlink()  # unlink() removes a symlink itself, never its target
                    removed += 1
        return removed

    @staticmethod
    def _load_host_id(directory: Path, notes: list[StateNote]) -> str:
        path = directory / HOST_ID_NAME
        data = _read_private_file(path, "host id file")
        if data is not None:
            text = data.decode("ascii", errors="replace").strip()
            if _HEX32.fullmatch(text):
                return text
            notes.append(StateNote.HOST_ID_RESET)
        else:
            notes.append(StateNote.HOST_ID_CREATED)
        host_id = secrets.token_hex(16)
        try:
            _atomic_write(directory, HOST_ID_NAME, host_id.encode("ascii") + b"\n")
        except OSError as exc:
            msg = f"Cannot write the host id in {directory}: {exc.strerror}."
            raise StateError(msg) from None
        return host_id

    @staticmethod
    def _quarantine(directory: Path) -> None:
        with contextlib.suppress(OSError):
            os.replace(directory / CHECKPOINT_NAME, directory / (CHECKPOINT_NAME + ".corrupt"))

    @classmethod
    def _load_checkpoint(
        cls, directory: Path, configured: set[str], notes: list[StateNote]
    ) -> dict[str, SourceState]:
        data = _read_private_file(directory / CHECKPOINT_NAME, "checkpoint")
        if data is None:
            return {}
        try:
            if len(data) > MAX_STATE_BYTES:
                raise ValueError
            document = json.loads(data.decode("utf-8"), parse_constant=_reject_constant)
            if not isinstance(document, dict) or not isinstance(document.get("sources"), dict):
                raise ValueError
            version = document.get("version")
            if isinstance(version, bool) or not isinstance(version, int):
                raise ValueError
        except (ValueError, RecursionError, UnicodeDecodeError):
            cls._quarantine(directory)
            notes.append(StateNote.CHECKPOINT_CORRUPT_RESET)
            return {}
        if version > STATE_VERSION:
            msg = (
                f"The checkpoint in {directory} was written by a newer collector "
                f"(format {version}); refusing to overwrite it."
            )
            raise StateError(msg)
        if version < STATE_VERSION:
            cls._quarantine(directory)
            notes.append(StateNote.CHECKPOINT_INCOMPATIBLE_RESET)
            return {}
        states: dict[str, SourceState] = {}
        dropped = pruned = 0
        for key, raw in document["sources"].items():
            if key not in configured:
                pruned += 1
                continue
            parsed = parse_source_state(raw)
            if parsed is None:
                dropped += 1
            else:
                states[key] = parsed
        if dropped:
            notes.append(StateNote.ENTRIES_DROPPED)
        if pruned:
            notes.append(StateNote.SOURCES_PRUNED)
        return states

    @property
    def host_id(self) -> str:
        return self._host_id

    def get(self, source: PurePosixPath | str) -> SourceState | None:
        return self._states.get(str(source))

    def put(self, source: PurePosixPath | str, state: SourceState) -> None:
        """Durably record ``state``. On failure nothing changes, in memory or on disk."""
        updated = {**self._states, str(source): state}
        document = {
            "version": STATE_VERSION,
            "sources": {k: v.to_json() for k, v in sorted(updated.items())},
        }
        payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")
        try:
            _atomic_write(self._dir, CHECKPOINT_NAME, payload)
        except OSError as exc:
            msg = f"Cannot write the checkpoint in {self._dir}: {exc.strerror}."
            raise StateError(msg) from None
        self._states = updated

    def close(self) -> None:
        if self._lock_fd is not None:
            os.close(self._lock_fd)  # releases the flock
            self._lock_fd = None


def _reject_constant(_: str) -> None:
    raise ValueError  # NaN / Infinity are not valid checkpoint content
