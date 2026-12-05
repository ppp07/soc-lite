import os
from pathlib import Path

import pytest

from soc_collector.errors import ConfigError
from soc_collector.secrets import Secret, read_key_file, validate_key
from tests.conftest import FAKE_KEY


def test_secret_is_redacted_everywhere() -> None:
    secret = Secret(FAKE_KEY)
    assert FAKE_KEY not in repr(secret)
    assert FAKE_KEY not in str(secret)
    assert FAKE_KEY not in f"{secret!r} {secret}"
    assert secret.reveal() == FAKE_KEY


def test_reads_private_key_file(key_file: Path) -> None:
    assert read_key_file(key_file).reveal() == FAKE_KEY


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o660, 0o644, 0o666, 0o620, 0o602])
def test_rejects_group_or_world_accessible_key_file(key_file: Path, mode: int) -> None:
    key_file.chmod(mode)
    with pytest.raises(ConfigError, match="unsafe permissions"):
        read_key_file(key_file)


def test_accepts_read_only_owner_mode(key_file: Path) -> None:
    key_file.chmod(0o400)
    assert read_key_file(key_file).reveal() == FAKE_KEY


def test_rejects_symlink(key_file: Path, tmp_path: Path) -> None:
    link = tmp_path / "link.key"
    link.symlink_to(key_file)
    with pytest.raises(ConfigError, match="symbolic link"):
        read_key_file(link)


def test_rejects_directory(tmp_path: Path) -> None:
    directory = tmp_path / "dir"
    directory.mkdir(mode=0o700)
    with pytest.raises(ConfigError, match="not a regular file"):
        read_key_file(directory)


def test_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="API key file"):
        read_key_file(tmp_path / "absent")


def test_rejects_other_owner(key_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(key_file).st_uid + 1)
    with pytest.raises(ConfigError, match="not owned"):
        read_key_file(key_file)


def test_rejects_oversized_and_non_ascii(tmp_path: Path) -> None:
    big = tmp_path / "big"
    big.write_text("a" * 5000)
    big.chmod(0o600)
    with pytest.raises(ConfigError, match="large"):
        read_key_file(big)
    odd = tmp_path / "odd"
    odd.write_bytes(b"\xff\xfe" + b"a" * 30)
    odd.chmod(0o600)
    with pytest.raises(ConfigError, match="non-ASCII"):
        read_key_file(odd)


@pytest.mark.parametrize("bad", ["", "short", "has space " + "a" * 20, "a" * 200, "key\nline" * 4])
def test_rejects_malformed_key_without_echoing_it(bad: str) -> None:
    with pytest.raises(ConfigError) as info:
        validate_key(bad, "test")
    if bad:
        assert bad not in str(info.value)


def test_unsafe_file_error_never_contains_key_content(key_file: Path) -> None:
    key_file.chmod(0o644)
    with pytest.raises(ConfigError) as info:
        read_key_file(key_file)
    assert FAKE_KEY not in str(info.value)
