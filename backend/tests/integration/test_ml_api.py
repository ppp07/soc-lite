"""ML API: status, background run, analyst feedback, RBAC and audit, through the real app."""

import asyncio
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient

from app.core.config import Settings
from app.db.client import create_client
from app.main import create_app
from app.modules.ml import model as ml_model
from app.modules.ml.artifacts import ModelStore
from app.modules.ml.evaluation import EvaluationSetup, run_synthetic_evaluation
from app.modules.ml.repository import MlRepository
from app.modules.ml.training import build_manifest
from tests.integration.conftest import Team
from tests.integration.helpers import API, Seeder, bearer

pytestmark = pytest.mark.mongo

ATTACKER = "203.0.113.9"


@pytest.fixture(scope="module")
def trained() -> ml_model.FittedModel:
    return run_synthetic_evaluation(EvaluationSetup(train_windows=96))[0]


@pytest.fixture
def ml_settings(db_settings: Settings, tmp_path: Any) -> Settings:
    return db_settings.model_copy(
        update={"ml_enabled": True, "ml_model_dir": str(tmp_path / "models")}
    )


@pytest.fixture
def ml_client(ml_settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(ml_settings), raise_server_exceptions=False) as client:
        yield client


@pytest.fixture
def ml_seed(mongo_uri: str, db_name: str, ml_client: TestClient) -> Seeder:
    _ = ml_client
    return Seeder(mongo_uri, db_name)


@pytest.fixture
def ml_team(ml_seed: Seeder, ml_client: TestClient) -> Team:
    users = {
        "viewer": ("vera", "viewer"),
        "analyst": ("ann", "analyst"),
        "analyst2": ("bob", "analyst"),
        "admin": ("root", "admin"),
    }
    ids = {key: ml_seed.user(name, role) for key, (name, role) in users.items()}
    return Team(tokens={key: bearer(ml_client, name) for key, (name, _r) in users.items()}, ids=ids)


def register_model(settings: Settings, fitted: ml_model.FittedModel) -> str:
    async def go() -> str:
        client = create_client(settings)
        try:
            database = client[settings.mongodb_db]
            store = ModelStore(settings.ml_model_dir)
            saved = store.save(fitted, now=datetime.now(UTC))
            manifest = build_manifest(
                fitted, saved.version, saved.artifact, saved.sha256, saved.size_bytes,
                settings=settings, window_seconds=settings.ml_window_seconds,
                training={"data_kind": "synthetic", "windows": 1600},
                metrics={"data_kind": "synthetic", "notice": "SIMULATED"}, now=datetime.now(UTC),
            )  # fmt: skip
            await MlRepository(database).register_and_activate(manifest)
            return manifest.version
        finally:
            await client.close()

    return asyncio.run(go())


def insert_attack(uri: str, db: str, ip: str = ATTACKER, n: int = 150) -> None:
    start = datetime.now(UTC) - timedelta(minutes=50)
    with MongoClient[dict[str, Any]](uri) as client:
        client[db].events.insert_many(
            [
                {
                    "timestamp": start + timedelta(seconds=i),
                    "ingested_at": datetime.now(UTC),
                    "category": "authentication",
                    "action": "ssh_login",
                    "outcome": "failure",
                    "severity": "medium",
                    "severity_rank": 2,
                    "description": "simulated",
                    "source_ip": ip,
                    "destination_ip": "10.9.0.1",
                    "source_app": "sshd",
                    "metadata": {"username": f"u{i % 2}"},
                }
                for i in range(n)
            ]
        )


def run_and_wait(client: TestClient, team: Team) -> dict[str, Any]:
    response = client.post(f"{API}/ml/run", headers=team.tokens["admin"])
    assert response.status_code == 202, response.text
    return wait_for_run(client, team)


def wait_for_run(client: TestClient, team: Team) -> dict[str, Any]:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        status = client.get(f"{API}/ml/status", headers=team.tokens["viewer"]).json()
        if status["last_run"] is not None and not status["running"]:
            return status  # type: ignore[no-any-return]
        time.sleep(0.2)
    raise AssertionError("the background run did not finish")


@pytest.fixture
def ml_alert_id(
    ml_client: TestClient, ml_team: Team, ml_settings: Settings, trained: ml_model.FittedModel,
    mongo_uri: str, db_name: str,
) -> str:  # fmt: skip
    register_model(ml_settings, trained)
    insert_attack(mongo_uri, db_name)
    run_and_wait(ml_client, ml_team)
    page = ml_client.get(
        f"{API}/alerts", params={"rule_key": "ml.anomaly"}, headers=ml_team.tokens["viewer"]
    ).json()
    assert page["items"], page
    return str(page["items"][0]["id"])


@pytest.fixture
def rule_alert_id(ml_client: TestClient, ml_team: Team) -> str:
    """A real alert from the real rule engine, ingested through the API."""
    key = ml_client.post(
        f"{API}/api-keys", json={"name": "c"}, headers=ml_team.tokens["admin"]
    ).json()["api_key"]
    now = datetime.now(UTC)
    events = [
        {
            "timestamp": (now - timedelta(seconds=120 - i * 0.5)).isoformat(),
            "category": "authentication", "action": "ssh_login", "outcome": "failure",
            "severity": "medium", "description": "x", "source_ip": "198.51.100.77",
            "source_app": "sshd", "metadata": {"username": "root"}, "fingerprint": f"r{i}",
        }
        for i in range(25)
    ]  # fmt: skip
    response = ml_client.post(
        f"{API}/ingest/events", json={"events": events}, headers={"X-API-Key": key}
    )
    assert response.status_code == 201, response.text
    assert (
        ml_client.post(f"{API}/detection/run", headers=ml_team.tokens["admin"]).status_code == 200
    )
    items = ml_client.get(f"{API}/alerts", headers=ml_team.tokens["viewer"]).json()["items"]
    return str(next(a["id"] for a in items if a["source"] == "rule"))


class TestStatus:
    def test_reports_no_model_before_training(self, ml_client: TestClient, ml_team: Team) -> None:
        body = ml_client.get(f"{API}/ml/status", headers=ml_team.tokens["viewer"]).json()
        assert body["enabled"] is True
        assert body["advisory_only"] is True
        assert body["model"] is None
        assert body["last_run"] is None
        assert body["feedback"]["precision"] is None
        assert "synthetic" in body["notice"]

    def test_describes_the_active_model_and_labels_its_data(
        self, ml_client: TestClient, ml_team: Team, ml_settings: Settings,
        trained: ml_model.FittedModel,
    ) -> None:  # fmt: skip
        version = register_model(ml_settings, trained)
        body = ml_client.get(f"{API}/ml/status", headers=ml_team.tokens["viewer"]).json()
        assert body["model"]["version"] == version
        assert body["model"]["training_data_kind"] == "synthetic"
        assert "sha256" not in str(body)  # integrity details stay server-side
        assert "library_versions" not in body["model"]  # no version disclosure to viewers
        assert "artifact" not in str(body)

    def test_every_role_that_may_read_can_read(self, ml_client: TestClient, ml_team: Team) -> None:
        for role in ("viewer", "analyst", "admin"):
            assert (
                ml_client.get(f"{API}/ml/status", headers=ml_team.tokens[role]).status_code == 200
            )


class TestRun:
    def test_run_returns_immediately_and_finishes_in_the_background(
        self, ml_client: TestClient, ml_team: Team, ml_settings: Settings,
        trained: ml_model.FittedModel,
    ) -> None:  # fmt: skip
        register_model(ml_settings, trained)
        started = time.monotonic()
        response = ml_client.post(f"{API}/ml/run", headers=ml_team.tokens["admin"])
        assert response.status_code == 202
        assert response.json() == {"status": "started"}
        assert time.monotonic() - started < 2
        assert wait_for_run(ml_client, ml_team)["last_run"]["status"] == "ok"

    def test_only_admins_may_start_a_run(self, ml_client: TestClient, ml_team: Team) -> None:
        for role in ("viewer", "analyst"):
            assert ml_client.post(f"{API}/ml/run", headers=ml_team.tokens[role]).status_code == 403
        assert ml_client.post(f"{API}/ml/run").status_code == 401

    def test_a_run_is_audited(self, ml_client: TestClient, ml_team: Team, ml_seed: Seeder) -> None:
        run_and_wait(ml_client, ml_team)
        (record,) = ml_seed.audit(action="ml.run")
        assert record["actor_id"] == ml_team.ids["admin"]

    def test_scoring_is_refused_when_disabled(self, db_client: TestClient, team: Team) -> None:
        response = db_client.post(f"{API}/ml/run", headers=team.tokens["admin"])
        assert response.status_code == 409
        assert "disabled" in response.json()["detail"]

    def test_no_model_is_reported_not_raised(self, ml_client: TestClient, ml_team: Team) -> None:
        assert run_and_wait(ml_client, ml_team)["last_run"]["status"] == "no_model"


class TestMlAlertsInTheExistingPipeline:
    def test_the_alert_appears_in_the_normal_alert_list_with_its_source(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str
    ) -> None:
        page = ml_client.get(f"{API}/alerts", headers=ml_team.tokens["viewer"]).json()
        match = next(a for a in page["items"] if a["id"] == ml_alert_id)
        assert match["source"] == "ml"
        assert match["rule_key"] == "ml.anomaly"
        assert match["status"] == "new"
        assert "fingerprint" not in match
        assert "ml" not in match

    def test_the_detail_explains_the_score_for_an_analyst(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str
    ) -> None:
        detail = ml_client.get(
            f"{API}/alerts/{ml_alert_id}", headers=ml_team.tokens["viewer"]
        ).json()
        ml = detail["ml"]
        assert ml["model_version"].startswith("if-")
        assert ml["anomaly_score"] >= ml["threshold"]
        assert ml["training_data_kind"] == "synthetic"
        assert ml["contributions"][0]["direction"] == "higher"
        assert ml["contributions"][0]["label"]
        assert "not an exact account" in ml["explanation_note"]
        assert detail["evidence"]  # the linked events are retrievable like any alert's
        assert detail["mitre"] == []

    def test_the_existing_workflow_works_on_ml_alerts(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str
    ) -> None:
        ack = ml_client.post(
            f"{API}/alerts/{ml_alert_id}/acknowledge", headers=ml_team.tokens["analyst"]
        )
        assert ack.status_code == 200
        assert ack.json()["status"] == "acknowledged"
        assert ack.json()["source"] == "ml"

    def test_rule_alerts_are_unchanged_and_marked_as_rule_alerts(
        self, ml_client: TestClient, ml_team: Team, rule_alert_id: str
    ) -> None:
        detail = ml_client.get(
            f"{API}/alerts/{rule_alert_id}", headers=ml_team.tokens["viewer"]
        ).json()
        assert detail["source"] == "rule"
        assert detail["ml"] is None

    def test_rule_detection_and_ml_scoring_coexist_in_one_database(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str, rule_alert_id: str
    ) -> None:
        page = ml_client.get(f"{API}/alerts", headers=ml_team.tokens["viewer"]).json()
        sources = {a["id"]: a["source"] for a in page["items"]}
        assert sources[ml_alert_id] == "ml"
        assert sources[rule_alert_id] == "rule"

    def test_dashboard_endpoints_still_work_with_ml_alerts_present(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str
    ) -> None:
        _ = ml_alert_id
        summary = ml_client.get(f"{API}/dashboard/summary", headers=ml_team.tokens["viewer"])
        assert summary.status_code == 200, summary.text
        assert summary.json()["open_alerts"]["value"] >= 1  # the ML alert is counted like any other


class TestFeedback:
    def put(
        self, client: TestClient, team: Team, alert_id: str, role: str = "analyst", **body: Any
    ) -> Any:
        return client.put(
            f"{API}/alerts/{alert_id}/ml-feedback", json=body, headers=team.tokens[role]
        )

    def test_an_analyst_can_record_a_verdict_and_it_is_audited_without_the_note(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str, ml_seed: Seeder
    ) -> None:
        response = self.put(
            ml_client, ml_team, ml_alert_id, verdict="false_positive", note="Backup job, expected"
        )
        assert response.status_code == 200, response.text
        assert response.json()["verdict"] == "false_positive"
        assert response.json()["by"] == "ann"
        (record,) = ml_seed.audit(action="alert.ml_feedback")
        assert record["details"] == {"verdict": "false_positive"}
        assert "Backup" not in str(record)

    def test_resubmitting_replaces_the_verdict_instead_of_adding_another(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str
    ) -> None:
        self.put(ml_client, ml_team, ml_alert_id, verdict="false_positive")
        self.put(ml_client, ml_team, ml_alert_id, verdict="true_positive")
        feedback = ml_client.get(f"{API}/ml/status", headers=ml_team.tokens["viewer"]).json()[
            "feedback"
        ]
        assert feedback["total"] == 1
        assert feedback["true_positive"] == 1
        assert feedback["false_positive"] == 0

    def test_precision_stays_unavailable_until_enough_alerts_are_judged(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str
    ) -> None:
        self.put(ml_client, ml_team, ml_alert_id, verdict="true_positive")
        feedback = ml_client.get(f"{API}/ml/status", headers=ml_team.tokens["viewer"]).json()[
            "feedback"
        ]
        assert feedback["precision"] is None
        assert feedback["minimum_judged_for_precision"] > 1
        assert "never fed back" in feedback["note"]

    def test_control_characters_in_a_note_are_neutralised_and_a_blank_note_is_refused(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str, mongo_uri: str, db_name: str
    ) -> None:
        ok = self.put(
            ml_client, ml_team, ml_alert_id, verdict="unsure", note="line1\nFAKE LOG \x1b[31m red"
        )
        assert ok.status_code == 200
        assert "\n" not in ok.json()["note"]
        assert "\x1b" not in ok.json()["note"]
        with MongoClient[dict[str, Any]](mongo_uri) as client:
            stored = client[db_name].ml_feedback.find_one({})
        assert stored is not None
        assert "\x1b" not in stored["note"]
        blank = self.put(ml_client, ml_team, ml_alert_id, verdict="unsure", note="  \n\t ")
        assert blank.status_code == 422

    def test_one_analyst_cannot_overwrite_anothers_verdict(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str, mongo_uri: str, db_name: str
    ) -> None:
        self.put(ml_client, ml_team, ml_alert_id, "analyst", verdict="true_positive")
        self.put(ml_client, ml_team, ml_alert_id, "analyst2", verdict="false_positive")
        with MongoClient[dict[str, Any]](mongo_uri) as client:
            rows = list(client[db_name].ml_feedback.find({"alert_id": ml_alert_id}))
        assert sorted((r["username"], r["verdict"]) for r in rows) == [
            ("ann", "true_positive"),
            ("bob", "false_positive"),
        ]

    def test_viewers_cannot_give_feedback(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str
    ) -> None:
        assert (
            self.put(ml_client, ml_team, ml_alert_id, "viewer", verdict="unsure").status_code == 403
        )
        assert (
            ml_client.put(
                f"{API}/alerts/{ml_alert_id}/ml-feedback", json={"verdict": "unsure"}
            ).status_code
            == 401
        )

    def test_feedback_applies_only_to_ml_alerts(
        self, ml_client: TestClient, ml_team: Team, rule_alert_id: str
    ) -> None:
        assert self.put(ml_client, ml_team, rule_alert_id, verdict="unsure").status_code == 409

    def test_unknown_and_malformed_ids_are_handled(
        self, ml_client: TestClient, ml_team: Team
    ) -> None:
        assert (
            self.put(ml_client, ml_team, "507f1f77bcf86cd799439011", verdict="unsure").status_code
            == 404
        )
        assert self.put(ml_client, ml_team, "not-an-id", verdict="unsure").status_code in {404, 422}

    @pytest.mark.parametrize(
        "body",
        [
            {},
            {"verdict": "maybe"},
            {"verdict": "unsure", "extra": 1},
            {"verdict": "unsure", "note": ""},
            {"verdict": "unsure", "note": "x" * 1001},
        ],
    )
    def test_invalid_bodies_are_rejected(
        self, body: dict[str, Any], ml_client: TestClient, ml_team: Team, ml_alert_id: str
    ) -> None:
        assert self.put(ml_client, ml_team, ml_alert_id, **body).status_code == 422

    def test_feedback_never_changes_the_alert_or_the_model(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str
    ) -> None:
        before = ml_client.get(
            f"{API}/alerts/{ml_alert_id}", headers=ml_team.tokens["viewer"]
        ).json()
        model_before = ml_client.get(f"{API}/ml/status", headers=ml_team.tokens["viewer"]).json()[
            "model"
        ]
        self.put(ml_client, ml_team, ml_alert_id, verdict="false_positive")
        after = ml_client.get(
            f"{API}/alerts/{ml_alert_id}", headers=ml_team.tokens["viewer"]
        ).json()
        model_after = ml_client.get(f"{API}/ml/status", headers=ml_team.tokens["viewer"]).json()[
            "model"
        ]
        assert after == before
        assert model_after == model_before


class TestAdvisoryOnly:
    def test_a_high_score_does_not_touch_accounts_keys_or_ingestion(
        self, ml_client: TestClient, ml_team: Team, ml_alert_id: str, ml_seed: Seeder,
        mongo_uri: str, db_name: str,
    ) -> None:  # fmt: skip
        _ = (ml_alert_id, ml_seed)
        with MongoClient[dict[str, Any]](mongo_uri) as client:
            db = client[db_name]
            assert db.users.count_documents({"is_active": False}) == 0
            assert db.users.count_documents({"locked_until": {"$ne": None}}) == 0
            assert db.api_keys.count_documents({"revoked_at": {"$ne": None}}) == 0
        # Ingestion from the "anomalous" IP is still accepted.
        key = ml_client.post(
            f"{API}/api-keys", json={"name": "c"}, headers=ml_team.tokens["admin"]
        ).json()["api_key"]
        event = {
            "timestamp": datetime.now(UTC).isoformat(), "category": "authentication",
            "action": "ssh_login", "outcome": "failure", "severity": "low",
            "description": "x", "source_ip": ATTACKER, "source_app": "sshd",
        }  # fmt: skip
        response = ml_client.post(
            f"{API}/ingest/events", json={"events": [event]}, headers={"X-API-Key": key}
        )
        assert response.status_code == 201
