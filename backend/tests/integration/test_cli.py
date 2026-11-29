from collections.abc import Iterator
from typing import Any

import pytest
from pymongo import MongoClient

from app.cli import create_admin
from app.core.config import get_settings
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
