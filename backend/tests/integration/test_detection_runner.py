"""Triggers other than the API: the CLI command and the opt-in interval loop."""

import json
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient
from pymongo.errors import AutoReconnect

from app.cli import main
from app.core.config import Environment, Settings, get_settings
from app.main import create_app
from app.modules.detection.repository import AlertsRepository
from app.modules.detection.rules.auth_failures import RepeatedFailedLogin

pytestmark = pytest.mark.mongo


def seed_attack(uri: str, db_name: str, n: int = 25) -> None:
    now = datetime.now(UTC)
    docs: list[dict[str, Any]] = [
        {
            "timestamp": now - timedelta(seconds=60 - i * 0.5),
            "ingested_at": now,
            "category": "authentication",
            "action": "ssh_login",
            "outcome": "failure",
            "severity": "low",
            "severity_rank": 1,
            "description": "simulated",
            "source_ip": "203.0.113.9",
            "destination_ip": None,
            "source_app": "sshd",
            "metadata": {},
        }
        for i in range(n)
    ]
    with MongoClient[dict[str, Any]](uri) as client:
        client[db_name].events.insert_many(docs)


def alert_rules(uri: str, db_name: str) -> list[str]:
    with MongoClient[dict[str, Any]](uri) as client:
        return sorted(a["rule_key"] for a in client[db_name].alerts.find({}))


@pytest.fixture
def cli_env(monkeypatch: pytest.MonkeyPatch, mongo_uri: str, db_name: str) -> Iterator[None]:
    monkeypatch.setenv("SOC_MONGODB_URI", mongo_uri)
    monkeypatch.setenv("SOC_MONGODB_DB", db_name)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.mark.usefixtures("cli_env")
def test_cli_detect_records_alerts_and_is_idempotent(
    mongo_uri: str, db_name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    seed_attack(mongo_uri, db_name)
    assert main(["detect"]) == 0
    summary = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert summary["alerts_created"] == 2
    assert alert_rules(mongo_uri, db_name) == ["auth.brute_force", "auth.repeated_failed_login"]
    assert main(["detect"]) == 0
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["alerts_created"] == 0
    assert alert_rules(mongo_uri, db_name) == ["auth.brute_force", "auth.repeated_failed_login"]


@pytest.mark.usefixtures("cli_env")
def test_cli_detect_exits_zero_and_prints_the_summary_when_clean(
    mongo_uri: str, db_name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    seed_attack(mongo_uri, db_name)
    assert main(["detect"]) == 0
    captured = capsys.readouterr()
    summary = json.loads(captured.out.strip().splitlines()[-1])
    assert summary["rule_errors"] == summary["detection_errors"] == 0
    assert captured.err == ""


@pytest.mark.usefixtures("cli_env")
def test_cli_detect_exits_one_on_a_detection_error_but_keeps_the_alerts(
    mongo_uri: str,
    db_name: str,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seed_attack(mongo_uri, db_name)
    real = AlertsRepository.insert

    async def insert(self: AlertsRepository, alert: dict[str, Any]) -> Any:
        if alert["rule_key"] == "auth.brute_force":
            raise AutoReconnect("simulated")
        return await real(self, alert)

    monkeypatch.setattr(AlertsRepository, "insert", insert)
    assert main(["detect"]) == 1
    captured = capsys.readouterr()
    summary = json.loads(captured.out.strip().splitlines()[-1])  # the full summary still prints
    assert summary["detection_errors"] == 1
    assert summary["alerts_created"] == 1
    assert "1 rule/detection error" in captured.err
    assert alert_rules(mongo_uri, db_name) == ["auth.repeated_failed_login"]  # kept

    monkeypatch.setattr(AlertsRepository, "insert", real)  # recovery: exits 0, completes the set
    assert main(["detect"]) == 0
    assert alert_rules(mongo_uri, db_name) == ["auth.brute_force", "auth.repeated_failed_login"]


@pytest.mark.usefixtures("cli_env")
def test_cli_detect_exits_one_on_a_rule_error(
    mongo_uri: str,
    db_name: str,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> None:
        msg = "simulated rule bug"
        raise RuntimeError(msg)

    seed_attack(mongo_uri, db_name)
    monkeypatch.setattr(RepeatedFailedLogin, "evaluate", boom)
    assert main(["detect"]) == 1
    summary = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert summary["rule_errors"] == 1
    assert alert_rules(mongo_uri, db_name) == ["auth.brute_force"]  # the other rules still ran


def test_cli_detect_without_database_fails_cleanly(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("SOC_MONGODB_URI", raising=False)
    monkeypatch.setattr("app.cli.get_settings", lambda: Settings(_env_file=None))
    assert main(["detect"]) == 1
    assert "SOC_MONGODB_URI" in capsys.readouterr().err


def test_interval_loop_creates_alerts_without_a_request(
    mongo_uri: str, db_name: str, db_settings: Settings
) -> None:
    seed_attack(mongo_uri, db_name)
    settings = db_settings.model_copy(update={"detection_interval_seconds": 1})
    with TestClient(create_app(settings), raise_server_exceptions=False):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not alert_rules(mongo_uri, db_name):
            time.sleep(0.2)
    assert alert_rules(mongo_uri, db_name) == ["auth.brute_force", "auth.repeated_failed_login"]


def test_interval_loop_is_off_by_default(
    mongo_uri: str, db_name: str, db_settings: Settings
) -> None:
    assert db_settings.detection_interval_seconds == 0
    seed_attack(mongo_uri, db_name)
    with TestClient(create_app(db_settings), raise_server_exceptions=False):
        time.sleep(1.5)
    assert alert_rules(mongo_uri, db_name) == []


def test_interval_setting_is_bounded() -> None:
    with pytest.raises(ValueError, match="detection_interval_seconds"):
        Settings(_env_file=None, environment=Environment.TEST, detection_interval_seconds=-1)
