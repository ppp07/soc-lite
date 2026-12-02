"""Operator CLI for ML: the only path that creates a model artifact."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pymongo import MongoClient

from app.cli import main
from app.core.config import get_settings
from app.modules.ml.schemas import RunSummaryOut
from app.modules.ml.service import MlScoringService

pytestmark = pytest.mark.mongo


@pytest.fixture
def ml_env(
    monkeypatch: pytest.MonkeyPatch, mongo_uri: str, db_name: str, tmp_path: Path
) -> Iterator[Path]:
    models = tmp_path / "models"
    monkeypatch.setenv("SOC_MONGODB_URI", mongo_uri)
    monkeypatch.setenv("SOC_MONGODB_DB", db_name)
    monkeypatch.setenv("SOC_ML_MODEL_DIR", str(models))
    monkeypatch.setenv("SOC_ML_ENABLED", "true")
    get_settings.cache_clear()
    yield models
    get_settings.cache_clear()


def test_synthetic_training_registers_and_labels_the_model(
    ml_env: Path, mongo_uri: str, db_name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["ml-train", "--data", "synthetic"]) == 0
    out = capsys.readouterr().out
    assert "training data: synthetic" in out
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        doc = client[db_name].ml_models.find_one({"status": "active"})
    assert doc is not None
    assert doc["training"]["data_kind"] == "synthetic"
    artifact = ml_env / doc["artifact"]
    assert artifact.exists()
    assert (artifact.stat().st_mode & 0o777) == 0o600
    assert doc["sha256"][:12] in out


def test_training_on_an_empty_deployment_fails_cleanly_and_creates_nothing(
    ml_env: Path, capsys: pytest.CaptureFixture[str], mongo_uri: str, db_name: str
) -> None:
    assert main(["ml-train", "--data", "stored"]) == 1
    assert "training windows" in capsys.readouterr().err
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        assert client[db_name].ml_models.count_documents({}) == 0
    assert not ml_env.exists() or not list(ml_env.iterdir())


def test_score_without_a_model_reports_it(ml_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _ = ml_env
    assert main(["ml-score"]) == 0
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["status"] == "no_model"


def test_train_then_score_runs_end_to_end(ml_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _ = ml_env
    assert main(["ml-train", "--data", "synthetic"]) == 0
    capsys.readouterr()
    assert main(["ml-score"]) == 0
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["status"] == "ok"


def test_an_open_model_directory_is_refused(
    ml_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ml_env.mkdir(mode=0o755)
    ml_env.chmod(0o755)
    assert main(["ml-train", "--data", "synthetic"]) == 1
    assert "chmod 700" in capsys.readouterr().err


def test_registering_a_model_is_audited_as_an_operator_action(
    ml_env: Path, mongo_uri: str, db_name: str
) -> None:
    _ = ml_env
    assert main(["ml-train", "--data", "synthetic"]) == 0
    with MongoClient[dict[str, Any]](mongo_uri) as client:
        (record,) = list(client[db_name].audit_logs.find({"action": "ml.model_register"}))
        version = client[db_name].ml_models.find_one({"status": "active"})["version"]  # type: ignore[index]
    assert record["actor_id"] == "system"
    assert record["target_id"] == version
    assert record["details"] == {"data_kind": "synthetic", "source": "cli"}


def _summary(status: str, persist_errors: int = 0) -> RunSummaryOut:
    now = datetime.now(UTC)
    return RunSummaryOut(
        status=status,  # type: ignore[arg-type]
        started_at=now,
        finished_at=now,
        persist_errors=persist_errors,
    )


@pytest.mark.parametrize(
    ("status", "persist_errors", "exit_code"),
    [
        ("ok", 0, 0),
        ("no_model", 0, 0),
        ("disabled", 0, 0),
        ("error", 0, 1),
        ("model_error", 0, 1),
        ("timeout", 0, 1),
        ("ok", 1, 1),  # alerts were lost while persisting
    ],
)
def test_score_exit_code_reflects_the_outcome_and_the_summary_always_prints(
    ml_env: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    status: str,
    persist_errors: int,
    exit_code: int,
) -> None:
    _ = ml_env

    async def run(self: MlScoringService, now: datetime | None = None) -> RunSummaryOut:
        return _summary(status, persist_errors)

    monkeypatch.setattr(MlScoringService, "run", run)
    assert main(["ml-score"]) == exit_code
    captured = capsys.readouterr()
    printed = json.loads(captured.out.strip().splitlines()[-1])  # the full summary, every time
    assert printed["status"] == status
    assert printed["persist_errors"] == persist_errors
    assert ("did not complete cleanly" in captured.err) == bool(exit_code)


def test_score_with_a_tampered_model_exits_one_and_prints_model_error(
    ml_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["ml-train", "--data", "synthetic"]) == 0
    artifact = next(ml_env.glob("*.joblib"))
    data = bytearray(artifact.read_bytes())
    data[len(data) // 2] ^= 0xFF
    artifact.write_bytes(bytes(data))
    capsys.readouterr()
    assert main(["ml-score"]) == 1
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["status"] == "model_error"
