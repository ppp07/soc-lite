"""Checkpoint store: atomic durable writes, strict validation, hostile state directories."""

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

import pytest

from soc_collector.errors import StateError
from soc_collector.state import (
    CHECKPOINT_NAME,
    HOST_ID_NAME,
    LOCK_NAME,
    MAX_STATE_BYTES,
    STATE_VERSION,
    CheckpointStore,
    SourceState,
    StateNote,
    parse_source_state,
)

GEN = "a" * 32
SRC = "/var/log/auth.log"
HEX64 = "b" * 64
needs_posix_owner = pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file permissions")


def good(**overrides: Any) -> SourceState:
    values: dict[str, Any] = {"generation_id": GEN, "dev": 7, "ino": 11, "offset": 500}
    return SourceState(**{**values, **overrides})


def open_store(directory: Path, sources: tuple[str, ...] = (SRC,)) -> CheckpointStore:
    return CheckpointStore.open(directory, sources)


def write_checkpoint(directory: Path, document: Any, mode: int = 0o600) -> Path:
    path = directory / CHECKPOINT_NAME
    path.write_bytes(document if isinstance(document, bytes) else json.dumps(document).encode())
    path.chmod(mode)
    return path


def entry(**overrides: Any) -> dict[str, Any]:
    return {**good().to_json(), **overrides}


# --- creation, permissions, persistence --------------------------------------------------------


def test_a_missing_state_directory_is_created_private(tmp_path: Path) -> None:
    directory = tmp_path / "state"
    store = open_store(directory)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert StateNote.DIR_CREATED in store.notes
    assert StateNote.HOST_ID_CREATED in store.notes
    assert re.fullmatch(r"[0-9a-f]{32}", store.host_id)
    store.close()


def test_state_files_are_private_and_complete(tmp_path: Path) -> None:
    store = open_store(tmp_path / "s")
    store.put(SRC, good())
    for name in (CHECKPOINT_NAME, HOST_ID_NAME, LOCK_NAME):
        assert stat.S_IMODE((tmp_path / "s" / name).stat().st_mode) == 0o600
    assert not [p for p in (tmp_path / "s").iterdir() if p.name.endswith(".tmp")]
    store.close()


def test_state_round_trips_across_restarts(tmp_path: Path) -> None:
    first = open_store(tmp_path / "s")
    state = good(head_len=10, head_sha256=HEX64, anchor_len=5, anchor_sha256=HEX64)
    first.put(SRC, state)
    host = first.host_id
    first.close()
    second = open_store(tmp_path / "s")
    assert second.get(SRC) == state
    assert second.host_id == host  # the fingerprint namespace is stable across restarts
    assert second.notes == []
    second.close()


def test_the_checkpoint_is_canonical_ascii_json(tmp_path: Path) -> None:
    store = open_store(tmp_path / "s")
    store.put(SRC, good())
    document = json.loads((tmp_path / "s" / CHECKPOINT_NAME).read_bytes())
    assert document["version"] == STATE_VERSION
    assert document["sources"][SRC]["generation_id"] == GEN
    store.close()


# --- single instance ---------------------------------------------------------------------------


def test_a_second_instance_is_refused_until_the_first_closes(tmp_path: Path) -> None:
    first = open_store(tmp_path / "s")
    with pytest.raises(StateError, match="Another collector instance"):
        open_store(tmp_path / "s")
    first.close()
    open_store(tmp_path / "s").close()


def test_close_is_idempotent(tmp_path: Path) -> None:
    store = open_store(tmp_path / "s")
    store.close()
    store.close()


# --- hostile state directory -------------------------------------------------------------------


def test_a_symlinked_state_directory_is_rejected(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    (tmp_path / "link").symlink_to(real)
    with pytest.raises(StateError, match="symbolic link"):
        open_store(tmp_path / "link")
    assert list(real.iterdir()) == []  # nothing was written through the link


def test_a_state_path_that_is_a_file_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "s").write_text("x")
    with pytest.raises(StateError, match="not a directory"):
        open_store(tmp_path / "s")


@pytest.mark.parametrize("mode", [0o770, 0o707, 0o777, 0o720])
def test_a_group_or_world_writable_state_directory_is_rejected(tmp_path: Path, mode: int) -> None:
    directory = tmp_path / "s"
    directory.mkdir()
    directory.chmod(mode)
    with pytest.raises(StateError, match="writable by group or others"):
        open_store(directory)


def test_a_foreign_owned_state_directory_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(directory).st_uid + 1)
    with pytest.raises(StateError, match="not owned"):
        open_store(directory)


def test_a_missing_parent_directory_is_a_clean_error(tmp_path: Path) -> None:
    with pytest.raises(StateError, match="Cannot create"):
        open_store(tmp_path / "absent" / "s")


@needs_posix_owner
def test_an_unwritable_state_directory_is_a_clean_error(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o500)
    try:
        with pytest.raises(StateError):
            open_store(directory)
    finally:
        directory.chmod(0o700)


# --- hostile state files -----------------------------------------------------------------------


def test_a_symlinked_checkpoint_is_rejected_and_its_target_untouched(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    victim = tmp_path / "victim"
    victim.write_text("precious")
    (directory / CHECKPOINT_NAME).symlink_to(victim)
    with pytest.raises(StateError, match="cannot be opened safely"):
        open_store(directory)
    assert victim.read_text() == "precious"


def test_a_symlinked_host_id_is_rejected(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    victim = tmp_path / "victim"
    victim.write_text(GEN)
    (directory / HOST_ID_NAME).symlink_to(victim)
    with pytest.raises(StateError):
        open_store(directory)
    assert victim.read_text() == GEN


def test_a_group_writable_checkpoint_is_rejected(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    write_checkpoint(directory, {"version": 1, "sources": {}}, mode=0o660)
    with pytest.raises(StateError, match="writable by group or others"):
        open_store(directory)


def test_a_checkpoint_that_is_a_directory_or_fifo_is_rejected(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    os.mkfifo(directory / CHECKPOINT_NAME)
    with pytest.raises(StateError, match="not a regular file"):
        open_store(directory)  # must not block on the FIFO


def test_a_foreign_owned_checkpoint_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    write_checkpoint(directory, {"version": 1, "sources": {}})
    real = os.geteuid()
    calls = {"n": 0}

    def fake() -> int:
        calls["n"] += 1
        return real if calls["n"] == 1 else real + 1  # the directory check passes, the file fails

    monkeypatch.setattr(os, "geteuid", fake)
    with pytest.raises(StateError, match="not owned"):
        open_store(directory)


# --- malformed / hostile checkpoint content ----------------------------------------------------

HOSTILE: dict[str, bytes] = {
    "empty": b"",
    "garbage": b"\x00\xff\xfenot json",
    "truncated": b'{"version":1,"sources":{"/var/log/auth.log":{"generation_id":"',
    "array": b"[]",
    "scalar": b"42",
    "null": b"null",
    "no_sources": b'{"version":1}',
    "sources_not_object": b'{"version":1,"sources":[]}',
    "version_string": b'{"version":"1","sources":{}}',
    "version_bool": b'{"version":true,"sources":{}}',
    "version_missing": b'{"sources":{}}',
    "nan": b'{"version":NaN,"sources":{}}',
    "infinity": b'{"version":1,"sources":{},"x":Infinity}',
    "deeply_nested": b"[" * 100000 + b"]" * 100000,
    "bad_utf8": b'{"version":1,"sources":{"\xff":{}}}',
    "huge": b'{"version":1,"sources":{},"pad":"' + b"a" * (MAX_STATE_BYTES + 10) + b'"}',
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_a_malformed_checkpoint_is_quarantined_and_never_crashes(tmp_path: Path, name: str) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    write_checkpoint(directory, HOSTILE[name])
    store = open_store(directory)
    assert store.get(SRC) is None
    assert StateNote.CHECKPOINT_CORRUPT_RESET in store.notes
    assert (directory / (CHECKPOINT_NAME + ".corrupt")).exists()  # evidence is kept
    store.put(SRC, good())  # and the store is usable afterwards
    store.close()
    reopened = open_store(directory)
    assert reopened.get(SRC) == good()
    reopened.close()


def test_a_newer_checkpoint_version_fails_closed_and_is_not_overwritten(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    path = write_checkpoint(directory, {"version": STATE_VERSION + 1, "sources": {}})
    before = path.read_bytes()
    with pytest.raises(StateError, match="newer collector"):
        open_store(directory)
    assert path.read_bytes() == before


def test_an_older_checkpoint_version_is_reset_not_misread(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    write_checkpoint(directory, {"version": 0, "sources": {SRC: entry()}})
    store = open_store(directory)
    assert store.get(SRC) is None
    assert StateNote.CHECKPOINT_INCOMPATIBLE_RESET in store.notes
    store.close()


def test_invalid_entries_are_dropped_individually(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    write_checkpoint(
        directory,
        {"version": 1, "sources": {SRC: entry(), "/b": entry(offset=-1), "/c": entry()}},
    )
    store = open_store(directory, (SRC, "/b"))
    assert store.get(SRC) == good()
    assert store.get("/b") is None  # dropped: invalid offset
    assert StateNote.ENTRIES_DROPPED in store.notes
    assert StateNote.SOURCES_PRUNED in store.notes  # "/c" is no longer configured
    store.close()


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        "x",
        {},
        entry(generation_id="A" * 32),  # uppercase
        entry(generation_id="a" * 31),
        entry(generation_id=5),
        entry(dev=-1),
        entry(dev=True),
        entry(dev=1.5),
        entry(dev="1"),
        entry(ino=2**64),
        entry(offset=-1),
        entry(offset=2**63),
        entry(offset=True),
        entry(offset=10.0),
        entry(head_len=300, head_sha256=HEX64),  # beyond MAX_HEAD
        entry(head_len=10, head_sha256=HEX64, offset=5),  # head longer than the data read
        entry(head_len=0, head_sha256=HEX64),  # digest without length
        entry(head_len=4, head_sha256=""),  # length without digest
        entry(head_len=4, head_sha256="z" * 64),
        entry(head_len=4, head_sha256="B" * 64),
        entry(anchor_len=65, anchor_sha256=HEX64),
        entry(anchor_len=4, anchor_sha256="abc"),
        {k: v for k, v in entry().items() if k != "ino"},
    ],
)
def test_parse_source_state_rejects_anything_doubtful(bad: object) -> None:
    assert parse_source_state(bad) is None


def test_parse_source_state_ignores_unknown_extra_keys_but_accepts_a_good_entry() -> None:
    assert parse_source_state(entry(future="x")) == good()


# --- crash safety of the write itself ----------------------------------------------------------


def test_a_failed_replace_leaves_the_old_checkpoint_and_memory_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = open_store(tmp_path / "s")
    store.put(SRC, good(offset=100))
    real_replace = os.replace

    def broken(src: Any, dst: Any) -> None:
        if str(dst).endswith(CHECKPOINT_NAME):
            raise OSError(5, "simulated disk failure")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", broken)
    with pytest.raises(StateError, match="Cannot write the checkpoint"):
        store.put(SRC, good(offset=200))
    monkeypatch.undo()
    state = store.get(SRC)
    assert state is not None
    assert state.offset == 100  # in memory: not advanced
    assert not [p for p in (tmp_path / "s").iterdir() if p.name.endswith(".tmp")]
    store.close()
    reopened = open_store(tmp_path / "s")
    reopened_state = reopened.get(SRC)
    assert reopened_state is not None
    assert reopened_state.offset == 100  # on disk: not advanced
    reopened.close()


def test_a_failed_write_never_corrupts_the_existing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = open_store(tmp_path / "s")
    store.put(SRC, good(offset=100))

    def broken(fd: int) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fsync", broken)
    with pytest.raises(StateError):
        store.put(SRC, good(offset=300))
    monkeypatch.undo()
    document = json.loads((tmp_path / "s" / CHECKPOINT_NAME).read_bytes())
    assert document["sources"][SRC]["offset"] == 100
    store.close()


def test_leftover_temp_files_from_a_crash_are_removed_on_open(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    (directory / f"{CHECKPOINT_NAME}.4242.tmp").write_text("{partial")
    (directory / f"{HOST_ID_NAME}.4242.tmp").write_text("x")
    (directory / "unrelated.tmp").write_text("keep")
    store = open_store(directory)
    assert StateNote.TEMP_FILES_REMOVED in store.notes
    assert sorted(p.name for p in directory.iterdir() if p.name.endswith(".tmp")) == [
        "unrelated.tmp"
    ]
    store.close()


def test_a_symlink_planted_as_a_temp_file_is_unlinked_not_followed(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    victim = tmp_path / "victim"
    victim.write_text("precious")
    (directory / f"{CHECKPOINT_NAME}.{os.getpid()}.tmp").symlink_to(victim)
    store = open_store(directory)
    store.put(SRC, good())  # would otherwise write through the planted link
    assert victim.read_text() == "precious"
    store.close()


def test_a_symlink_planted_after_open_does_not_redirect_the_write(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    store = open_store(directory)
    victim = tmp_path / "victim"
    victim.write_text("precious")
    (directory / f"{CHECKPOINT_NAME}.{os.getpid()}.tmp").symlink_to(victim)
    store.put(SRC, good())
    assert victim.read_text() == "precious"
    assert json.loads((directory / CHECKPOINT_NAME).read_bytes())["sources"]
    store.close()


# --- host id -----------------------------------------------------------------------------------


@pytest.mark.parametrize("content", [b"", b"short", b"Z" * 32, b"\xff" * 40, b"a" * 33])
def test_an_invalid_host_id_is_regenerated_and_reported(tmp_path: Path, content: bytes) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    path = directory / HOST_ID_NAME
    path.write_bytes(content)
    path.chmod(0o600)
    store = open_store(directory)
    assert StateNote.HOST_ID_RESET in store.notes
    assert re.fullmatch(r"[0-9a-f]{32}", store.host_id)
    store.close()


def test_errors_never_contain_checkpoint_contents(tmp_path: Path) -> None:
    directory = tmp_path / "s"
    directory.mkdir(mode=0o700)
    write_checkpoint(
        directory, {"version": STATE_VERSION + 1, "sources": {}, "secret": "TOPSECRETVALUE"}
    )
    with pytest.raises(StateError) as info:
        open_store(directory)
    assert "TOPSECRETVALUE" not in str(info.value)
