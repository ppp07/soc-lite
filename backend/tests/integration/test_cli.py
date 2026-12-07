from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from pymongo import MongoClient

from app.cli import create_admin, main, reset_admin_password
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


# --- reset-admin-password -------------------------------------------------------------------

OLD_PW = "the original passphrase"
NEW_PW = "a brand new passphrase"


def _seed(mongo_uri: str, db_name: str) -> dict[str, dict[str, Any]]:
    """Insert an admin, an analyst, an inactive admin and a bystander admin; return the docs."""
    from datetime import UTC, datetime

    from app.core.security import hash_password

    def doc(username: str, role: str, *, active: bool = True) -> dict[str, Any]:
        return {
            "email": f"{username}@example.com",
            "username": username,
            "password_hash": hash_password(OLD_PW),
            "role": role,
            "is_active": active,
            "failed_login_count": 3,
            "locked_until": datetime(2999, 1, 1, tzinfo=UTC),
            "created_at": datetime(2024, 1, 1, tzinfo=UTC),
            "last_login_at": None,
        }

    docs = [
        doc("parth", "admin"),
        doc("other-admin", "admin"),
        doc("analyst1", "analyst"),
        doc("retired", "admin", active=False),
    ]
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        client[db_name].users.insert_many(docs)
        client[db_name].events.insert_one({"marker": "keep"})
        return {d["username"]: d for d in client[db_name].users.find({})}


def _audit(mongo_uri: str, db_name: str) -> list[dict[str, Any]]:
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        return list(client[db_name].audit_logs.find({"action": "system.admin_password_recovery"}))


@pytest.mark.anyio
@pytest.mark.usefixtures("cli_env")
async def test_reset_preserves_account_and_rehashes_with_argon2(
    mongo_uri: str, db_name: str
) -> None:
    from app.core.security import verify_password

    before = _seed(mongo_uri, db_name)
    assert await reset_admin_password("Parth", NEW_PW) == "parth"
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        users = {d["username"]: d for d in client[db_name].users.find({})}
        assert client[db_name].users.count_documents({}) == 4
        assert client[db_name].events.count_documents({"marker": "keep"}) == 1
    after = users["parth"]
    assert after["password_hash"].startswith("$argon2id$")
    assert verify_password(NEW_PW, after["password_hash"])
    assert not verify_password(OLD_PW, after["password_hash"])
    changed = {"password_hash", "tokens_valid_from", "failed_login_count", "locked_until"}
    for key in set(before["parth"]) | set(after):
        if key not in changed:
            assert after[key] == before["parth"][key], key
    assert after["failed_login_count"] == 0
    assert after["locked_until"] is None
    assert after["tokens_valid_from"] is not None
    for name in ("other-admin", "analyst1", "retired"):  # unrelated accounts untouched
        assert users[name] == before[name]


@pytest.mark.anyio
@pytest.mark.usefixtures("cli_env")
@pytest.mark.parametrize("username", ["analyst1", "retired", "ghost"])
async def test_reset_refuses_non_admin_inactive_and_unknown(
    mongo_uri: str, db_name: str, username: str
) -> None:
    from app.core.errors import NotFoundError

    before = _seed(mongo_uri, db_name)
    with pytest.raises(NotFoundError):
        await reset_admin_password(username, NEW_PW)
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        after = {d["username"]: d for d in client[db_name].users.find({})}
    assert after == before  # nothing changed, nothing created
    events = _audit(mongo_uri, db_name)
    assert [e["outcome"] for e in events] == ["denied"]
    assert NEW_PW not in str(events)


@pytest.mark.anyio
@pytest.mark.usefixtures("cli_env")
async def test_reset_enforces_password_policy_without_changes(mongo_uri: str, db_name: str) -> None:
    before = _seed(mongo_uri, db_name)
    with pytest.raises(ValidationFailedError):
        await reset_admin_password("parth", "password1234")
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        assert {d["username"]: d for d in client[db_name].users.find({})} == before


@pytest.mark.anyio
@pytest.mark.usefixtures("cli_env")
async def test_reset_audit_event_has_no_secrets(mongo_uri: str, db_name: str) -> None:
    _seed(mongo_uri, db_name)
    await reset_admin_password("parth", NEW_PW)
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        new_hash = client[db_name].users.find_one({"username": "parth"})["password_hash"]  # type: ignore[index]
        target = str(client[db_name].users.find_one({"username": "parth"})["_id"])  # type: ignore[index]
    (event,) = _audit(mongo_uri, db_name)
    assert event["outcome"] == "success"
    assert event["actor_id"] == "system"
    assert event["target_type"] == "user"
    assert event["target_id"] == target
    assert event["details"] == {"username": "parth", "via": "cli"}
    assert NEW_PW not in str(event)
    assert new_hash not in str(event)


@pytest.mark.usefixtures("cli_env")
def test_main_reset_admin_password_via_prompt(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mongo_uri: str,
    db_name: str,
) -> None:
    _seed(mongo_uri, db_name)
    _prompts(monkeypatch, NEW_PW, NEW_PW)
    assert main(["reset-admin-password", "--username", "parth"]) == 0
    out = capsys.readouterr()
    assert "password reset for administrator 'parth'" in out.out
    assert NEW_PW not in out.out + out.err
    assert "argon2" not in out.out + out.err

    _prompts(monkeypatch, NEW_PW, "different passphrase!")
    assert main(["reset-admin-password", "--username", "parth"]) == 2
    _prompts(monkeypatch, NEW_PW, NEW_PW)
    assert main(["reset-admin-password", "--username", "analyst1"]) == 1
    err = capsys.readouterr().err
    assert "No active administrator" in err
    assert NEW_PW not in err
    assert len(_audit(mongo_uri, db_name)) == 2  # one success, one denied


@pytest.mark.anyio
@pytest.mark.usefixtures("cli_env")
async def test_seed_playbooks_installs_valid_starters_once_and_needs_an_admin(
    mongo_uri: str, db_name: str
) -> None:
    from app.cli import seed_playbooks

    await create_admin("root", "root@example.com", "a perfectly fine passphrase", force=False)
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        client[db_name].users.insert_one(
            {
                "email": "v@example.com", "username": "vera", "password_hash": "x",
                "role": "viewer", "is_active": True, "failed_login_count": 0,
                "locked_until": None, "created_at": datetime.now(UTC), "last_login_at": None,
            }
        )  # fmt: skip
    with pytest.raises(RuntimeError, match="administrator"):
        await seed_playbooks("vera")
    assert await seed_playbooks("root") == (3, 0)
    assert await seed_playbooks("root") == (0, 3)
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        docs = list(client[db_name].playbooks.find({}))
        audit = client[db_name].audit_logs.count_documents({"action": "playbook.create"})
    assert len(docs) == 3
    assert audit == 3
    impactful = {"block_ip", "disable_account", "isolate_endpoint"}
    for doc in docs:
        if any(s["action"] in impactful for s in doc["steps"]):
            assert doc["requires_approval"] is True


@pytest.mark.anyio
@pytest.mark.usefixtures("cli_env")
async def test_response_recover_reports_zero_when_nothing_is_stale() -> None:
    from app.cli import response_recover

    assert await response_recover() == 0
