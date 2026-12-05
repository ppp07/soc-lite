"""Delivery against the REAL backend: its router, authentication, rate limiter, validation,
source ``allowed_apps`` and MongoDB unique index, in-process through Starlette's TestClient
(no sockets) and a throwaway database. Nothing here touches the Compose stack or any deployment.

Run with the backend's environment and the disposable MongoDB:

    TEST_MONGODB_URI=mongodb://127.0.0.1:27018 PYTHONPATH=src:../backend \
      uv run --project ../backend pytest tests/contract/test_delivery_contract.py
"""

import importlib
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from soc_collector.metrics import Counter
from soc_collector.pipeline import PipelineState
from soc_collector.sender import (
    Disposition,
    EventSender,
    FailureKind,
    HttpResponse,
)
from tests.delivery_support import Harness, SimulatedCrash, log_line, server_config

API = "/api/v1"
PASSWORD = "correct horse battery staple"


class AppTransport:
    """A ``Transport`` that sends the request to the real FastAPI app in-process."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def post(
        self, url: str, headers: Mapping[str, str], body: bytes, timeout: float
    ) -> HttpResponse:
        response = self._client.post(urlsplit(url).path, content=body, headers=dict(headers))
        return HttpResponse(
            response.status_code,
            {k.lower(): v for k, v in response.headers.items()},
            response.content,
        )


@dataclass
class Live:
    client: Any
    transport: AppTransport
    admin: dict[str, str]
    uri: str
    db_name: str
    backend: Any

    def events(self) -> list[dict[str, Any]]:
        with self.backend.pymongo.MongoClient(self.uri, tz_aware=True) as mongo:
            return list(mongo[self.db_name].events.find({}))

    def create_key(self, *, allowed_apps: list[str] | None = None) -> tuple[str, str | None]:
        """A key bound to a new source with ``allowed_apps`` when given, else an unbound key."""
        if allowed_apps is None:
            r = self.client.post(f"{API}/api-keys", json={"name": "collector"}, headers=self.admin)
            assert r.status_code == 201, r.text
            return str(r.json()["api_key"]), None
        name = f"lab-{uuid.uuid4().hex[:8]}"
        r = self.client.post(
            f"{API}/sources", json={"name": name, "allowed_apps": allowed_apps}, headers=self.admin
        )
        assert r.status_code == 201, r.text
        source_id = str(r.json()["id"])
        k = self.client.post(
            f"{API}/sources/{source_id}/keys", json={"name": "k"}, headers=self.admin
        )
        assert k.status_code == 201, k.text
        return str(k.json()["api_key"]), source_id


@pytest.fixture
def live(backend: Any, mongo_uri: str) -> Callable[..., AbstractContextManager[Live]]:
    @contextmanager
    def make(**settings_overrides: Any) -> Iterator[Live]:
        testclient = importlib.import_module("fastapi.testclient")
        secret_str = importlib.import_module("pydantic").SecretStr
        core_config = backend.config
        security = importlib.import_module("app.core.security")
        main = importlib.import_module("app.main")
        name = f"soclite_collector_delivery_{uuid.uuid4().hex[:12]}"
        settings = core_config.Settings(
            _env_file=None,
            environment=core_config.Environment.TEST,
            log_json=True,
            cors_allowed_origins=["http://localhost:5173"],
            mongodb_uri=secret_str(mongo_uri),
            mongodb_db=name,
            jwt_secret=secret_str("test-only-signing-key-" + "k" * 32),
            **settings_overrides,
        )
        try:
            with testclient.TestClient(
                main.create_app(settings), raise_server_exceptions=False
            ) as client:
                with backend.pymongo.MongoClient(mongo_uri) as mongo:
                    mongo[name].users.insert_one(
                        {
                            "email": "root@example.com",
                            "username": "root",
                            "password_hash": security.hash_password(PASSWORD),
                            "role": "admin",
                            "is_active": True,
                            "failed_login_count": 0,
                            "locked_until": None,
                            "created_at": datetime.now(UTC),
                            "last_login_at": None,
                        }
                    )
                login = client.post(
                    f"{API}/auth/login", json={"username": "root", "password": PASSWORD}
                )
                assert login.status_code == 200, login.text
                admin = {"Authorization": f"Bearer {login.json()['access_token']}"}
                yield Live(client, AppTransport(client), admin, mongo_uri, name, backend)
        finally:
            with backend.pymongo.MongoClient(mongo_uri) as mongo:
                mongo.drop_database(name)

    return make


def lines(count: int, start: int = 0) -> list[str]:
    return [log_line(i) for i in range(start, start + count)]


def harness(tmp_path: Path, env: Live, key: str, **kwargs: Any) -> Harness:
    return Harness(tmp_path, api_key=key, transport=env.transport, **kwargs)


def test_collector_events_are_stored_and_the_checkpoint_follows(
    live: Callable[..., AbstractContextManager[Live]], tmp_path: Path
) -> None:
    with live() as env:
        key, _ = env.create_key()
        h = harness(tmp_path, env, key, batch_size=50)
        written = lines(120)
        h.rig.write_lines(*written)
        h.run_until_idle()
        stored = env.events()
        assert len(stored) == 120
        assert {e["fingerprint"] for e in stored} == {
            f"lc1:{h.rig.store.host_id}:{stored[0]['fingerprint'].split(':')[2]}:{offset}"
            for offset in _offsets(written)
        }
        assert h.checkpoint_offset() == h.line_end(120, written)
        assert h.pipeline.state is PipelineState.RUNNING
        assert h.metrics.value(Counter.EVENTS_SENT) == 120
        assert h.metrics.value(Counter.BATCHES_ACCEPTED) == 3


def _offsets(written: list[str]) -> list[int]:
    out, position = [], 0
    for line in written:
        out.append(position)
        position += len(line.encode()) + 1
    return out


def test_crash_after_acceptance_resends_and_the_real_index_deduplicates(
    live: Callable[..., AbstractContextManager[Live]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with live() as env:
        key, _ = env.create_key()
        h = harness(tmp_path, env, key, batch_size=100)
        written = lines(30)
        h.rig.write_lines(*written)

        def die(_: object) -> None:
            raise SimulatedCrash

        monkeypatch.setattr(h.rig.tailer, "commit", die)
        with pytest.raises(SimulatedCrash):
            h.pipeline.step()
        assert len(env.events()) == 30  # the real backend stored them
        assert h.checkpoint_offset() == 0  # the collector never learned
        h.restart()
        h.run_until_idle()
        assert len(env.events()) == 30  # still once each (real unique index)
        assert h.metrics.value(Counter.EVENTS_DUPLICATE) == 30  # the real server said so
        assert h.metrics.value(Counter.EVENTS_SENT) == 0
        assert h.checkpoint_offset() == h.line_end(30, written)


def test_a_wrong_key_halts_with_the_real_401_and_stores_nothing(
    live: Callable[..., AbstractContextManager[Live]], tmp_path: Path
) -> None:
    with live() as env:
        h = harness(tmp_path, env, "soclite_" + "z" * 40)
        h.rig.write_lines(*lines(5))
        h.pipeline.step()
        assert h.pipeline.state is PipelineState.HALTED
        assert h.pipeline.halt_reason is FailureKind.AUTH_REJECTED
        assert env.events() == []
        assert h.checkpoint_offset() == 0
        h.pipeline.step()  # halted: no further attempts
        assert env.events() == []


def test_a_source_that_does_not_allow_sshd_halts_and_recovers_without_loss(
    live: Callable[..., AbstractContextManager[Live]], tmp_path: Path
) -> None:
    with live() as env:
        key, source_id = env.create_key(allowed_apps=["nginx"])
        h = harness(tmp_path, env, key)
        written = lines(8)
        h.rig.write_lines(*written)
        h.pipeline.step()
        assert h.pipeline.state is PipelineState.HALTED
        assert h.pipeline.halt_reason is FailureKind.EVENTS_REJECTED
        assert env.events() == []
        assert h.checkpoint_offset() == 0
        status = (h.status_dir / "delivery_status.json").read_text()
        assert '"source_app"' in status  # the operator is told which field, not what content

        patched = env.client.patch(
            f"{API}/sources/{source_id}",
            json={"allowed_apps": ["nginx", "sshd"]},
            headers=env.admin,
        )
        assert patched.status_code == 200, patched.text
        h.restart()
        h.run_until_idle()
        assert len(env.events()) == 8  # nothing was lost or skipped
        assert h.checkpoint_offset() == h.line_end(8, written)


def test_the_real_rate_limit_is_a_retryable_429_with_retry_after(
    live: Callable[..., AbstractContextManager[Live]], tmp_path: Path
) -> None:
    with live(ingest_max_batch_size=50, ingest_rate_limit_per_minute=50) as env:
        key, _ = env.create_key()
        h = harness(tmp_path, env, key, batch_size=50)
        written = lines(100)
        h.rig.write_lines(*written)
        report = h.pipeline.step()
        assert len(env.events()) == 50  # first batch accepted
        assert h.checkpoint_offset() == h.line_end(50, written)  # and only that one committed
        assert report.state is PipelineState.BACKING_OFF
        assert h.metrics.value(Counter.DELIVERY_FAILURES, FailureKind.RATE_LIMITED) == 1
        assert h.metrics.value(Counter.HTTP_RESPONSES, "4xx") == 1
        assert report.wait_seconds >= 1  # Retry-After from the real limiter is honoured
        assert h.pipeline.pending_events == 50


def test_a_real_413_is_answered_by_sending_smaller_batches(
    live: Callable[..., AbstractContextManager[Live]], tmp_path: Path
) -> None:
    with live(ingest_max_batch_size=20, ingest_rate_limit_per_minute=600) as env:
        key, _ = env.create_key()
        h = harness(tmp_path, env, key, batch_size=50)
        written = lines(50)
        h.rig.write_lines(*written)
        h.run_until_idle()
        assert len(env.events()) == 50
        assert h.metrics.value(Counter.BATCH_SPLITS) >= 1
        assert h.checkpoint_offset() == h.line_end(50, written)


def test_the_real_207_for_an_invalid_event_halts_with_the_field_name(
    live: Callable[..., AbstractContextManager[Live]],
) -> None:
    with live() as env:
        key, _ = env.create_key()
        sender = EventSender(server_config(api_key=key), transport=env.transport)
        good = {
            "timestamp": "2026-12-03T19:00:00+00:00",
            "category": "authentication",
            "action": "ssh_login",
            "outcome": "failure",
            "severity": "low",
            "description": "x",
            "source_ip": "192.0.2.1",
            "source_app": "sshd",
            "fingerprint": "lc1:test:1",
        }
        bad = {**good, "category": "bogus", "fingerprint": "lc1:test:2"}
        result = sender.attempt([good, bad])
        assert result.disposition is Disposition.PERMANENT
        assert result.kind is FailureKind.EVENTS_REJECTED
        assert (result.accepted, result.rejected) == (1, 1)
        assert result.rejected_fields == ("category",)
        # The valid one was stored; the same batch resent reports it as a duplicate.
        again = sender.attempt([good])
        assert again.disposition is Disposition.ACK
        assert (again.accepted, again.duplicates) == (0, 1)


def test_the_real_backend_answers_201_with_counts_that_add_up(
    live: Callable[..., AbstractContextManager[Live]],
) -> None:
    with live() as env:
        key, _ = env.create_key()
        sender = EventSender(server_config(api_key=key), transport=env.transport)
        event = {
            "timestamp": "2026-12-03T19:00:00+00:00",
            "category": "authentication",
            "action": "ssh_login",
            "outcome": "failure",
            "severity": "low",
            "description": "x",
            "source_ip": "192.0.2.1",
            "source_app": "sshd",
        }
        result = sender.attempt([{**event, "fingerprint": f"lc1:t:{i}"} for i in range(5)])
        assert result.disposition is Disposition.ACK
        assert result.accepted == 5
