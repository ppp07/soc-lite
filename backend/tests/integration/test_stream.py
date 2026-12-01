"""``GET /stream`` over HTTP: auth, RBAC, no data in frames, lifecycle."""

import json
import threading
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from tests.integration.helpers import API, Seeder, bearer, create_api_key, ingest, make_event

pytestmark = pytest.mark.mongo


def read_frames(client: TestClient, headers: dict[str, str], *, stop_after: int) -> list[str]:
    frames: list[str] = []
    with client.stream("GET", f"{API}/stream", headers=headers) as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-accel-buffering"] == "no"
        for line in response.iter_lines():
            if line.startswith(("event:", "data:")):
                frames.append(line)
            events = len([f for f in frames if f.startswith("event:")])
            if events >= stop_after and frames[-1].startswith("data:"):
                break  # the data line of the last wanted event has arrived
    return frames


def test_requires_authentication(db_client: TestClient) -> None:
    assert db_client.get(f"{API}/stream").status_code == 401
    bad = db_client.get(f"{API}/stream", headers={"Authorization": "Bearer nope"})
    assert bad.status_code == 401


def test_query_string_tokens_are_not_accepted(db_client: TestClient, seed: Seeder) -> None:
    seed.user("vera")
    token = bearer(db_client, "vera")["Authorization"].split()[1]
    assert db_client.get(f"{API}/stream?access_token={token}").status_code == 401


def test_a_write_pushes_an_invalidation_without_any_data(
    db_client: TestClient, seed: Seeder
) -> None:
    seed.user("vera", "viewer")
    seed.user("root", "admin")
    viewer, admin = bearer(db_client, "vera"), bearer(db_client, "root")
    key = create_api_key(db_client, admin)

    def write_later() -> None:
        time.sleep(0.5)
        ingest(db_client, key, [make_event(fingerprint="rt-1", description="SECRET-DESC")])

    thread = threading.Thread(target=write_later)
    thread.start()
    frames = read_frames(db_client, viewer, stop_after=2)
    thread.join()
    assert frames[0] == "event: ready"
    assert "event: invalidate" in frames
    data = json.loads(next(f for f in frames if f.startswith("data:") and "topics" in f)[5:])
    assert data == {"topics": ["dashboard", "events"]}
    assert "SECRET-DESC" not in "".join(frames)  # hints only, never event content


def test_capacity_is_enforced_with_a_generic_503(
    db_settings: Settings, seed: Seeder, mongo_uri: str
) -> None:
    settings = db_settings.model_copy(update={"sse_max_subscribers": 1, "sse_max_per_user": 1})
    app: FastAPI = create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        seed.user("vera")
        headers = bearer(client, "vera")
        app.state.realtime.subscribe("someone-else")  # occupy the only slot
        response = client.get(f"{API}/stream", headers=headers)
    assert response.status_code == 503
    assert "someone-else" not in response.text


def _deactivate_later(seed: Seeder, username: str) -> threading.Thread:
    def work() -> None:
        time.sleep(0.4)
        seed.deactivate(username)

    thread = threading.Thread(target=work)
    thread.start()
    return thread


def test_session_changes_end_the_stream_within_a_heartbeat(
    db_settings: Settings, seed: Seeder
) -> None:
    settings = db_settings.model_copy(update={"sse_heartbeat_seconds": 1})
    app = create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        seed.user("vera", "viewer")
        headers = bearer(client, "vera")
        thread = _deactivate_later(seed, "vera")  # deactivated while connected
        frames = read_frames(client, headers, stop_after=2)
        thread.join()
        assert app.state.realtime.subscriber_count == 0  # unsubscribed once it ended
    assert frames[0] == "event: ready"
    assert 'data: {"reason":"session_changed"}' in frames
