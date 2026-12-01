"""ML scoring against a real MongoDB: alerts, deduplication, isolation from the rule engine.

The model is trained on SYNTHETIC data (see app/modules/ml/synthetic.py). These tests prove the
plumbing (verified loading, scoring, alert creation, failure handling); they say nothing about
accuracy on real traffic.
"""

import asyncio
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError

from app.core.config import Settings
from app.db.client import Document, create_client
from app.db.indexes import ALERTS, EVENTS, ML_MODELS, ensure_indexes
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository, RuleConfigRepository
from app.modules.detection.schemas import AlertStatus
from app.modules.detection.service import DetectionService, RulesService
from app.modules.events.repository import EventsRepository
from app.modules.ml import model as ml_model
from app.modules.ml import service as ml_service
from app.modules.ml.artifacts import ModelStore
from app.modules.ml.evaluation import EvaluationSetup, run_synthetic_evaluation
from app.modules.ml.repository import MlRepository
from app.modules.ml.service import ML_RULE_KEY, MlScoringService
from app.modules.ml.training import build_manifest, train_from_stored, train_synthetic

pytestmark = [pytest.mark.mongo, pytest.mark.anyio]

NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)  # aligned to 15 minutes
ATTACKER = "203.0.113.9"


@pytest.fixture(scope="module")
def trained() -> ml_model.FittedModel:
    return run_synthetic_evaluation(EvaluationSetup(train_windows=96))[0]


@pytest.fixture
def ml_settings(db_settings: Settings, tmp_path: Path) -> Settings:
    return db_settings.model_copy(
        update={"ml_enabled": True, "ml_model_dir": str(tmp_path / "models")}
    )


@dataclass
class Stack:
    settings: Settings
    database: AsyncDatabase[Document]
    repo: MlRepository
    store: ModelStore
    scorer: MlScoringService
    detection: DetectionService
    alerts: AlertsRepository


@pytest.fixture
async def stack(ml_settings: Settings) -> AsyncIterator[Stack]:
    client = create_client(ml_settings)
    try:
        database = client[ml_settings.mongodb_db]
        await ensure_indexes(database, ml_settings)
        events, alerts = EventsRepository(database), AlertsRepository(database)
        repo, store = MlRepository(database), ModelStore(ml_settings.ml_model_dir)
        rules = RulesService(
            RuleConfigRepository(database), AuditService(AuditRepository(database))
        )
        yield Stack(
            ml_settings, database, repo, store,
            MlScoringService(
                ml_settings, events, alerts, repo, store, AuditService(AuditRepository(database))
            ),
            DetectionService(ml_settings, events, alerts, rules), alerts,
        )  # fmt: skip
    finally:
        await client.close()


async def register(stack: Stack, fitted: ml_model.FittedModel) -> Any:
    saved = stack.store.save(fitted, now=datetime.now(UTC))
    manifest = build_manifest(
        fitted, saved.version, saved.artifact, saved.sha256, saved.size_bytes,
        settings=stack.settings, window_seconds=stack.settings.ml_window_seconds,
        training={"data_kind": "synthetic", "windows": 1600}, metrics={"data_kind": "synthetic"},
        now=datetime.now(UTC),
    )  # fmt: skip
    await stack.repo.register_and_activate(manifest)
    return manifest


def event_doc(at: datetime, *, ip: str = ATTACKER, outcome: str = "failure", **kw: Any) -> Document:
    return {
        "timestamp": at,
        "ingested_at": datetime.now(UTC),
        "category": kw.pop("category", "authentication"),
        "action": kw.pop("action", "ssh_login"),
        "outcome": outcome,
        "severity": kw.pop("severity", "medium"),
        "severity_rank": 2,
        "description": "simulated",
        "source_ip": ip,
        "destination_ip": kw.pop("destination_ip", "10.9.0.1"),
        "source_app": "sshd",
        "metadata": kw.pop("metadata", {"username": "root"}),
        "raw": "sensitive raw line",
    }


async def add_attack(stack: Stack, ip: str = ATTACKER, n: int = 150) -> None:
    start = NOW - timedelta(minutes=40)  # inside a completed window
    await stack.database[EVENTS].insert_many(
        [
            event_doc(start + timedelta(seconds=i), ip=ip, metadata={"username": f"u{i % 2}"})
            for i in range(n)
        ]
    )


async def add_normal(stack: Stack, ip: str = "10.0.0.5", n: int = 10) -> None:
    start = NOW - timedelta(minutes=40)
    await stack.database[EVENTS].insert_many(
        [
            event_doc(start + timedelta(seconds=40 * i), ip=ip, outcome="success",
                      severity="info", metadata={"username": "alice"})
            for i in range(n)
        ]
    )  # fmt: skip


async def ml_alerts(stack: Stack, **query: Any) -> list[dict[str, Any]]:
    cursor = stack.database[ALERTS].find({"rule_key": ML_RULE_KEY, **query})
    return [dict(d) async for d in cursor]


class TestScoring:
    async def test_an_unusual_window_becomes_an_advisory_ml_alert(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        manifest = await register(stack, trained)
        await add_attack(stack)
        summary = await stack.scorer.run(NOW)
        assert summary.status == "ok"
        assert summary.model_version == manifest.version
        assert summary.alerts_created >= 1
        (alert,) = await ml_alerts(stack, entity_key=f"ip:{ATTACKER}")
        assert alert["source"] == "ml"
        assert alert["status"] == AlertStatus.NEW.value
        assert alert["severity"] in {"low", "medium", "high"}  # never critical
        assert alert["mitre"] == []
        assert alert["ml"]["model_version"] == manifest.version
        assert alert["ml"]["anomaly_score"] >= manifest.threshold
        assert alert["ml"]["training_data_kind"] == "synthetic"
        assert alert["ml"]["contributions"]
        assert "failed authentications" in alert["description"]
        assert "Advisory only" in alert["description"]
        assert alert["entities"]["ips"] == [ATTACKER]
        assert 0 < len(alert["evidence_event_ids"]) <= 100
        assert alert["details"]["model_version"] == manifest.version

    async def test_running_again_does_not_duplicate_the_alert(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        await register(stack, trained)
        await add_attack(stack)
        first = await stack.scorer.run(NOW)
        before = len(await ml_alerts(stack))
        second = await stack.scorer.run(NOW + timedelta(minutes=2))
        assert first.alerts_created >= 1
        assert second.alerts_created == 0
        assert second.alerts_unchanged == first.alerts_created
        assert len(await ml_alerts(stack)) == before

    async def test_concurrent_runs_still_produce_one_alert(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        await register(stack, trained)
        await add_attack(stack)
        await asyncio.gather(stack.scorer.run(NOW), stack.scorer.run(NOW))
        assert len(await ml_alerts(stack, entity_key=f"ip:{ATTACKER}")) == 1

    async def test_an_alert_closed_by_an_analyst_is_not_raised_again(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        await register(stack, trained)
        await add_attack(stack)
        await stack.scorer.run(NOW)
        await stack.database[ALERTS].update_many(
            {"rule_key": ML_RULE_KEY}, {"$set": {"status": AlertStatus.FALSE_POSITIVE.value}}
        )
        again = await stack.scorer.run(NOW + timedelta(minutes=1))
        assert again.alerts_created == 0
        assert again.alerts_suppressed >= 1
        assert await ml_alerts(stack, status=AlertStatus.NEW.value) == []

    async def test_typical_traffic_does_not_alert_on_a_quiet_system(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        await register(stack, trained)
        await add_normal(stack)
        summary = await stack.scorer.run(NOW)
        assert summary.status == "ok"
        assert summary.windows_scored == 1
        assert summary.alerts_created == 0

    async def test_windows_with_too_few_events_are_skipped_not_alerted(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        await register(stack, trained)
        await add_attack(stack, n=4)
        summary = await stack.scorer.run(NOW)
        assert summary.windows_scored == 0
        assert summary.windows_skipped_few_events == 1
        assert await ml_alerts(stack) == []

    async def test_the_window_in_progress_is_never_scored(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        await register(stack, trained)
        await stack.database[EVENTS].insert_many(
            [event_doc(NOW + timedelta(seconds=i)) for i in range(150)]
        )  # inside the 12:00-12:15 window, which is still open at 12:05
        summary = await stack.scorer.run(NOW + timedelta(minutes=5))
        assert summary.windows_scored == 0
        assert await ml_alerts(stack) == []

    async def test_alert_volume_per_run_is_capped(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        capped = Stack(
            **{
                **stack.__dict__,
                "settings": stack.settings.model_copy(update={"ml_max_alerts_per_run": 2}),
            }
        )
        capped.scorer = MlScoringService(
            capped.settings, EventsRepository(stack.database), stack.alerts, stack.repo, stack.store
        )
        await register(capped, trained)
        for i in range(5):
            await add_attack(capped, ip=f"203.0.113.{10 + i}")
        summary = await capped.scorer.run(NOW)
        assert summary.alerts_created == 2
        assert summary.alerts_capped >= 3

    async def test_empty_database_is_a_clean_no_op(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        await register(stack, trained)
        summary = await stack.scorer.run(NOW)
        assert (summary.status, summary.windows_scored, summary.alerts_created) == ("ok", 0, 0)

    async def test_malformed_stored_events_are_counted_and_do_not_break_the_run(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        await register(stack, trained)
        await add_attack(stack)
        base = event_doc(NOW - timedelta(minutes=40))
        await stack.database[EVENTS].insert_many(
            [
                {**base, "source_ip": "not-an-ip"},
                {**base, "category": "bogus"},
                {k: v for k, v in base.items() if k != "action"},
                {**base, "timestamp": "yesterday"},
            ]
        )
        summary = await stack.scorer.run(NOW)
        assert summary.status == "ok"
        assert summary.events_malformed >= 3
        assert summary.alerts_created >= 1

    async def test_no_active_model_reports_no_model(self, stack: Stack) -> None:
        assert (await stack.scorer.run(NOW)).status == "no_model"

    async def test_disabled_scoring_does_nothing(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        await register(stack, trained)
        await add_attack(stack)
        off = MlScoringService(
            stack.settings.model_copy(update={"ml_enabled": False}),
            EventsRepository(stack.database), stack.alerts, stack.repo, stack.store,
        )  # fmt: skip
        assert (await off.run(NOW)).status == "disabled"
        assert await ml_alerts(stack) == []


class TestFailureIsolation:
    """ML failures must be contained: reported, logged, and never able to affect rule detection."""

    async def _brute_force(self, stack: Stack) -> None:
        # 25 failed logins in the last two minutes: the existing rules must fire on these.
        now = datetime.now(UTC)
        await stack.database[EVENTS].insert_many(
            [event_doc(now - timedelta(seconds=120 - i * 4), ip="198.51.100.77") for i in range(25)]
        )

    async def _rule_alert_count(self, stack: Stack) -> int:
        return await stack.database[ALERTS].count_documents({"rule_key": {"$ne": ML_RULE_KEY}})

    async def test_a_tampered_artifact_stops_ml_but_not_the_rule_engine(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        manifest = await register(stack, trained)
        path = Path(stack.settings.ml_model_dir) / manifest.artifact
        data = bytearray(path.read_bytes())
        data[100] ^= 0xFF
        path.write_bytes(bytes(data))
        await self._brute_force(stack)
        ml = await stack.scorer.run()
        rules = await stack.detection.run()
        assert ml.status == "model_error"
        assert rules.alerts_created >= 1
        assert await self._rule_alert_count(stack) >= 1
        assert await ml_alerts(stack) == []

    async def test_an_exception_during_inference_is_contained(
        self, stack: Stack, trained: ml_model.FittedModel, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await register(stack, trained)
        await add_attack(stack)
        await self._brute_force(stack)

        def explode(*_a: object, **_k: object) -> object:
            raise RuntimeError("model blew up")

        monkeypatch.setattr(ml_service, "_score_windows", explode)
        ml = await stack.scorer.run(NOW)
        rules = await stack.detection.run()
        assert ml.status == "error"
        assert rules.alerts_created >= 1

    async def test_a_model_error_during_scoring_is_contained(
        self, stack: Stack, trained: ml_model.FittedModel, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await register(stack, trained)
        await add_attack(stack)

        def fail(*_a: object, **_k: object) -> object:
            raise ml_model.ModelError("bad")

        monkeypatch.setattr(ml_model, "score", fail)
        assert (await stack.scorer.run(NOW)).status == "error"

    async def test_slow_inference_times_out_instead_of_hanging(
        self, stack: Stack, trained: ml_model.FittedModel, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await register(stack, trained)
        await add_attack(stack)
        slow = MlScoringService(
            stack.settings.model_copy(update={"ml_inference_timeout_seconds": 1}),
            EventsRepository(stack.database), stack.alerts, stack.repo, stack.store,
        )  # fmt: skip
        monkeypatch.setattr(ml_service, "_score_windows", lambda *_a: time.sleep(2))
        started = time.monotonic()
        summary = await slow.run(NOW)
        assert summary.status == "timeout"
        assert time.monotonic() - started < 1.9

    async def test_a_hand_edited_manifest_is_rejected_not_trusted(self, stack: Stack) -> None:
        await stack.database[ML_MODELS].insert_one(
            {"status": "active", "artifact": "../../etc/passwd"}
        )
        assert (await stack.scorer.run(NOW)).status == "model_error"

    async def test_a_deleted_artifact_is_a_model_error(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        manifest = await register(stack, trained)
        (Path(stack.settings.ml_model_dir) / manifest.artifact).unlink()
        assert (await stack.scorer.run(NOW)).status == "model_error"

    async def test_a_failure_persisting_one_alert_does_not_abort_the_run(
        self, stack: Stack, trained: ml_model.FittedModel, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await register(stack, trained)
        await add_attack(stack, ip="203.0.113.21")
        await add_attack(stack, ip="203.0.113.22")
        real = AlertsRepository.insert
        calls = 0

        async def flaky(self: AlertsRepository, alert: Document) -> Any:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("write failed")
            return await real(self, alert)

        monkeypatch.setattr(AlertsRepository, "insert", flaky)
        summary = await stack.scorer.run(NOW)
        assert summary.persist_errors == 1
        assert summary.alerts_created >= 1


async def integrity_audits(stack: Stack) -> list[dict[str, Any]]:
    cursor = stack.database["audit_logs"].find({"action": "ml.integrity_failure"})
    return [dict(d) async for d in cursor]


class TestIntegrityAudit:
    """Tamper signals are security events; operational failures are not."""

    async def test_a_tampered_artifact_writes_a_dedicated_security_audit_event(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        manifest = await register(stack, trained)
        path = Path(stack.settings.ml_model_dir) / manifest.artifact
        data = bytearray(path.read_bytes())
        data[100] ^= 0xFF
        path.write_bytes(bytes(data))
        assert (await stack.scorer.run(NOW)).status == "model_error"
        (record,) = await integrity_audits(stack)
        assert record["outcome"] == "failure"
        assert record["actor_id"] == "system"
        assert record["target_type"] == "ml_model"
        assert record["target_id"] == manifest.version
        assert record["details"] == {"reason": "hash_mismatch"}
        text = str(record)
        assert manifest.sha256 not in text
        assert manifest.artifact not in text
        assert stack.settings.ml_model_dir not in text

    async def test_repeated_runs_do_not_flood_the_audit_log(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        manifest = await register(stack, trained)
        path = Path(stack.settings.ml_model_dir) / manifest.artifact
        path.write_bytes(path.read_bytes()[:-1] + b"x")
        for _ in range(4):
            await stack.scorer.run(NOW)
        assert len(await integrity_audits(stack)) == 1

    async def test_a_widened_permission_is_an_integrity_event(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        manifest = await register(stack, trained)
        (Path(stack.settings.ml_model_dir) / manifest.artifact).chmod(0o666)
        await stack.scorer.run(NOW)
        (record,) = await integrity_audits(stack)
        assert record["details"] == {"reason": "artifact_permissions"}

    async def test_a_hand_edited_manifest_is_an_integrity_event(self, stack: Stack) -> None:
        await stack.database[ML_MODELS].insert_one({"status": "active", "artifact": "../../x"})
        await stack.scorer.run(NOW)
        (record,) = await integrity_audits(stack)
        assert record["details"] == {"reason": "manifest_invalid"}
        assert record["target_id"] is None

    async def test_a_missing_artifact_is_operational_not_a_tamper_event(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        manifest = await register(stack, trained)
        (Path(stack.settings.ml_model_dir) / manifest.artifact).unlink()
        assert (await stack.scorer.run(NOW)).status == "model_error"
        assert await integrity_audits(stack) == []

    async def test_library_version_drift_is_operational_not_a_tamper_event(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        manifest = await register(stack, trained)
        await stack.database[ML_MODELS].update_one(
            {"version": manifest.version}, {"$set": {"library_versions": {"scikit-learn": "0.0.1"}}}
        )
        assert (await stack.scorer.run(NOW)).status == "model_error"
        assert await integrity_audits(stack) == []

    async def test_a_healthy_load_does_not_audit_anything(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        await register(stack, trained)
        assert (await stack.scorer.run(NOW)).status == "ok"
        assert await integrity_audits(stack) == []

    async def test_an_audit_store_failure_does_not_break_the_run(
        self, stack: Stack, trained: ml_model.FittedModel, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        manifest = await register(stack, trained)
        (Path(stack.settings.ml_model_dir) / manifest.artifact).chmod(0o666)

        async def broken(*_a: object, **_k: object) -> None:
            raise RuntimeError("audit down")

        monkeypatch.setattr(AuditService, "record", broken)
        assert (await stack.scorer.run(NOW)).status == "model_error"


class TestModelRegistry:
    async def test_only_one_model_can_be_active(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        first = await register(stack, trained)
        second = first.model_copy(update={"version": "if-20300101t000000z-aaaaaaaa"})
        await stack.database[ML_MODELS].update_many({}, {"$set": {"status": "retired"}})
        await stack.database[ML_MODELS].update_one(
            {"version": first.version}, {"$set": {"status": "active"}}
        )
        with pytest.raises(DuplicateKeyError):
            await stack.database[ML_MODELS].insert_one(second.model_dump())

    async def test_registering_a_new_model_retires_the_previous_one(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        first = await register(stack, trained)
        await asyncio.sleep(1.1)  # versions embed a one-second timestamp
        second = await register(stack, trained)
        active = await stack.repo.active_manifest()
        assert active is not None
        assert active.version == second.version != first.version
        retired = await stack.database[ML_MODELS].find_one({"version": first.version})
        assert retired is not None
        assert retired["status"] == "retired"

    async def test_scoring_picks_up_a_newly_activated_model(
        self, stack: Stack, trained: ml_model.FittedModel
    ) -> None:
        first = await register(stack, trained)
        assert (await stack.scorer.run(NOW)).model_version == first.version
        await asyncio.sleep(1.1)
        second = await register(stack, trained)
        assert (await stack.scorer.run(NOW)).model_version == second.version


class TestTraining:
    async def test_synthetic_training_registers_a_clearly_labelled_model(
        self, stack: Stack
    ) -> None:
        manifest = await train_synthetic(stack.settings, stack.repo, stack.store)
        active = await stack.repo.active_manifest()
        assert active is not None
        assert active.version == manifest.version
        assert manifest.training["data_kind"] == "synthetic"
        assert manifest.metrics["data_kind"] == "synthetic"
        assert "SIMULATED" in manifest.metrics["notice"]
        assert manifest.metrics["metrics"]["precision"] is not None
        assert (Path(stack.settings.ml_model_dir) / manifest.artifact).exists()

    async def test_training_on_too_few_stored_events_is_refused_and_writes_nothing(
        self, stack: Stack
    ) -> None:
        await add_normal(stack, n=10)
        with pytest.raises(ml_model.InsufficientTrainingDataError):
            await train_from_stored(
                stack.settings, EventsRepository(stack.database), stack.alerts, stack.repo,
                stack.store, days=1, now=NOW,
            )  # fmt: skip
        assert await stack.repo.active_manifest() is None
        assert not Path(stack.settings.ml_model_dir).exists() or not list(
            Path(stack.settings.ml_model_dir).iterdir()
        )

    async def test_training_on_stored_events_excludes_rule_flagged_windows_and_reports_no_precision(
        self, stack: Stack
    ) -> None:
        from app.modules.ml.synthetic import generate

        settings = stack.settings.model_copy(update={"ml_min_training_windows": 50})
        window = timedelta(seconds=settings.ml_window_seconds)
        data = generate(seed=3, start=NOW - timedelta(hours=8), windows=32, window=window,
                        benign_entities=8, ip_prefix="10.7.0")  # fmt: skip
        docs = [
            event_doc(e.timestamp, ip=e.source_ip, outcome=e.outcome.value, severity="info",
                      metadata={"username": e.username or "x"}, destination_ip=e.destination_ip)
            for e in data.events
        ]  # fmt: skip
        await stack.database[EVENTS].insert_many(docs)
        flagged = data.events[0].timestamp
        await stack.database[ALERTS].insert_one(
            {"rule_key": "auth.brute_force", "entities": {"ips": ["10.7.0.1"]},
             "first_seen": flagged, "last_seen": flagged + timedelta(hours=1)}
        )  # fmt: skip
        manifest = await train_from_stored(
            settings, EventsRepository(stack.database), stack.alerts, stack.repo, stack.store,
            days=1, now=NOW,
        )  # fmt: skip
        assert manifest.training["data_kind"] == "stored_events"
        assert manifest.training["excluded_windows_with_rule_alerts"] > 0
        assert manifest.training["holdout_windows"] > 0
        metrics = manifest.metrics["metrics"]
        assert metrics["precision"] is None
        assert metrics["recall"] is None
        assert metrics["holdout_alert_rate"] is not None
        assert "unavailable" in manifest.metrics["notice"]
