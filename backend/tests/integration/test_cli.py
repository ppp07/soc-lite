from collections.abc import Iterator
from typing import Any

import pytest
from pymongo import MongoClient

from app.cli import create_admin, main
from app.core.config import Settings, get_settings
from app.core.errors import ValidationFailedError

pytestmark = pytest.mark.mongo


@pytest.fixture
def cli_env(monkeypatch: pytest.MonkeyPatch, mongo_uri: str, db_name: str) -> Iterator[None]:
    monkeypatch.setenv("SOC_MONGODB_URI", mongo_uri)
    monkeypatch.setenv("SOC_MONGODB_DB", db_name)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.mark.anyio
@pytest.mark.usefixtures("cli_env")
async def test_create_admin_then_refuses_second_without_force(mongo_uri: str, db_name: str) -> None:
    pw = "a perfectly fine passphrase"
    assert await create_admin("root", "root@example.com", pw, force=False) == "root"
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        doc = client[db_name].users.find_one({"username": "root"})
    assert doc is not None
    assert doc["role"] == "admin"
    assert doc["password_hash"].startswith("$argon2id$")
    assert pw not in str(doc)

    with pytest.raises(RuntimeError, match="already exists"):
        await create_admin("root2", "root2@example.com", pw, force=False)
    assert await create_admin("root2", "root2@example.com", pw, force=True) == "root2"


@pytest.mark.anyio
@pytest.mark.usefixtures("cli_env")
async def test_create_admin_enforces_password_policy() -> None:
    with pytest.raises(ValidationFailedError):
        await create_admin("root", "root@example.com", "password1234", force=False)


def _prompts(monkeypatch: pytest.MonkeyPatch, first: str, second: str) -> None:
    answers = iter([first, second])
    monkeypatch.setattr("app.cli.getpass.getpass", lambda _prompt: next(answers))


@pytest.mark.usefixtures("cli_env")
def test_main_creates_admin_via_prompt(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pw = "a perfectly fine passphrase"
    _prompts(monkeypatch, pw, pw)
    code = main(["create-admin", "--username", "root", "--email", "root@example.com"])
    out = capsys.readouterr()
    assert code == 0
    assert "created administrator 'root'" in out.out
    assert pw not in out.out + out.err


@pytest.mark.usefixtures("cli_env")
def test_main_rejects_mismatch_weak_password_and_bad_input(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["create-admin", "--username", "root", "--email", "root@example.com"]
    _prompts(monkeypatch, "one passphrase here", "another passphrase")
    assert main(args) == 2
    _prompts(monkeypatch, "password1234", "password1234")
    assert main(args) == 1  # policy violation reported, password never echoed
    _prompts(monkeypatch, "a perfectly fine passphrase", "a perfectly fine passphrase")
    assert main(["create-admin", "--username", "x", "--email", "nope"]) == 2
    captured = capsys.readouterr()
    assert "password1234" not in captured.out + captured.err
    assert "perfectly fine" not in captured.out + captured.err


def test_main_without_database_configured_fails_cleanly(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("SOC_MONGODB_URI", raising=False)
    get_settings.cache_clear()
    _prompts(monkeypatch, "a perfectly fine passphrase", "a perfectly fine passphrase")
    monkeypatch.setattr(
        "app.core.config.Settings.model_config", {**Settings.model_config, "env_file": None}
    )
    assert main(["create-admin", "--username", "root", "--email", "root@example.com"]) == 1
    assert "SOC_MONGODB_URI" in capsys.readouterr().err
    get_settings.cache_clear()


def test_main_reports_unreachable_database_without_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SOC_MONGODB_URI", "mongodb://127.0.0.1:1")
    monkeypatch.setenv("SOC_MONGODB_TIMEOUT_MS", "200")
    get_settings.cache_clear()
    _prompts(monkeypatch, "a perfectly fine passphrase", "a perfectly fine passphrase")
    assert main(["create-admin", "--username", "root", "--email", "root@example.com"]) == 1
    err = capsys.readouterr().err
    assert "could not reach or authenticate to MongoDB" in err
    assert "Traceback" not in err
    assert "127.0.0.1" not in err
    get_settings.cache_clear()
