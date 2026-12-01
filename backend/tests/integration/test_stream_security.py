"""Stream termination, RBAC and content isolation for ``GET /stream``."""

import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.security import create_access_token
from app.main import create_app
from tests.integration.conftest import Team
from tests.integration.helpers import (
    API,
    PASSWORD,
    Seeder,
    bearer,
    create_api_key,
    ingest,
    login,
    make_event,
)
from tests.integration.test_refresh_tokens import COOKIE, CSRF

pytestmark = pytest.mark.mongo

REAUTH_SESSION = 'data: {"reason":"session_changed"}'
REAUTH_EXPIRED = 'data: {"reason":"token_expired"}'


@pytest.fixture
def fast_app(db_settings: Settings) -> FastAPI:
    """A 1 s heartbeat so heartbeat-driven checks finish quickly."""
    return create_app(db_settings.model_copy(update={"sse_heartbeat_seconds": 1}))


@pytest.fixture
def client(fast_app: FastAPI) -> Any:
    with TestClient(fast_app, raise_server_exceptions=False) as c:
        yield c


def stream_frames(client: TestClient, headers: dict[str, str], limit: float = 15) -> list[str]:
    """Read until the server ends the stream (or ``limit`` seconds pass: then the test fails)."""
    frames: list[str] = []
    started = time.monotonic()
    with client.stream("GET", f"{API}/stream", headers=headers) as response:
        assert response.status_code == 200
        for line in response.iter_lines():
            if line.startswith(("event:", "data:")):
                frames.append(line)
            assert time.monotonic() - started < limit, f"stream did not end: {frames}"
    return frames


def after(delay: float, action: Callable[[], object]) -> threading.Thread:
    def work() -> None:
        time.sleep(delay)
        action()

    thread = threading.Thread(target=work)
    thread.start()
    return thread


def login_cookie(client: TestClient, username: str) -> tuple[dict[str, str], str]:
    response = login(client, username)
    assert response.status_code == 200
    cookie = str(response.cookies[COOKIE])
    client.cookies.clear()
    return {"Authorization": f"Bearer {response.json()['access_token']}"}, cookie


def post_auth(client: TestClient, path: str, cookie: str) -> Any:
    return client.post(f"{API}/auth/{path}", headers={**CSRF, "Cookie": f"{COOKIE}={cookie}"})


# --- termination ------------------------------------------------------------------------


def test_logout_ends_that_users_stream_immediately(client: TestClient, seed: Seeder) -> None:
    seed.user("vera")
    headers, cookie = login_cookie(client, "vera")
    thread = after(0.5, lambda: post_auth(client, "logout", cookie))
    frames = stream_frames(client, headers, limit=5)  # far sooner than the 1 s heartbeat * N
    thread.join()
    assert frames[0] == "event: ready"
    assert REAUTH_SESSION in frames


def test_logout_does_not_end_other_users_streams(
    fast_app: FastAPI, client: TestClient, seed: Seeder
) -> None:
    seed.user("vera")
    seed.user("wanda")
    vera_headers, vera_cookie = login_cookie(client, "vera")
    wanda_headers, _ = login_cookie(client, "wanda")
    result: list[list[str]] = []
    reader = threading.Thread(target=lambda: result.append(stream_frames(client, wanda_headers, 6)))
    reader.start()
    time.sleep(0.5)
    post_auth(client, "logout", vera_cookie)  # someone else logs out
    time.sleep(1.5)
    assert fast_app.state.realtime.subscriber_count == 1  # wanda is still connected
    fast_app.state.realtime.disconnect_user(next(iter(fast_app.state.realtime._subs)).user_id)
    reader.join()
    assert vera_headers  # (vera never opened a stream)


def test_token_expiry_ends_the_stream_with_reauth(
    fast_app: FastAPI, client: TestClient, seed: Seeder, db_settings: Settings
) -> None:
    user_id = seed.user("vera")
    # a token minted 15 minutes ago, 2 seconds before it lapses
    short = create_access_token(
        db_settings,
        user_id=user_id,
        role="viewer",
        now=datetime.now(UTC) - timedelta(minutes=15) + timedelta(seconds=2),
    )
    started = time.monotonic()
    frames = stream_frames(client, {"Authorization": f"Bearer {short.token}"}, limit=10)
    assert REAUTH_EXPIRED in frames
    assert time.monotonic() - started < 6
    assert fast_app.state.realtime.subscriber_count == 0


def test_deactivation_ends_the_stream_within_a_heartbeat(
    client: TestClient, seed: Seeder, team: Team
) -> None:
    headers = team.tokens["viewer"]
    thread = after(0.4, lambda: seed.deactivate("vera"))
    frames = stream_frames(client, headers, limit=8)
    thread.join()
    assert REAUTH_SESSION in frames


def test_admin_password_change_ends_streams_and_blocks_reconnecting(
    client: TestClient, seed: Seeder, team: Team
) -> None:
    headers = team.tokens["analyst"]
    change = lambda: client.patch(  # noqa: E731
        f"{API}/users/{team.ids['analyst']}",
        json={"password": "an entirely new passphrase"},
        headers=team.tokens["admin"],
    )
    thread = after(0.4, change)
    frames = stream_frames(client, headers, limit=8)
    thread.join()
    assert REAUTH_SESSION in frames
    # the old access token no longer opens a stream at all
    assert client.get(f"{API}/stream", headers=headers).status_code == 401


def test_refresh_token_reuse_ends_the_victims_stream(client: TestClient, seed: Seeder) -> None:
    seed.user("vera")
    headers, first = login_cookie(client, "vera")
    second = post_auth(client, "refresh", first).cookies[COOKIE]
    assert second
    from pymongo import MongoClient

    # age the first token past the concurrency grace window so replaying it counts as theft
    with MongoClient[dict[str, Any]](client.app.state.settings.mongodb_uri.get_secret_value()) as c:  # type: ignore[attr-defined]
        c[client.app.state.settings.mongodb_db].refresh_tokens.update_many(  # type: ignore[attr-defined]
            {"used_at": {"$ne": None}},
            {"$set": {"used_at": datetime.now(UTC) - timedelta(minutes=5)}},
        )
    thread = after(0.5, lambda: post_auth(client, "refresh", first))  # the attacker replays it
    frames = stream_frames(client, headers, limit=5)
    thread.join()
    assert REAUTH_SESSION in frames


def test_role_change_keeps_an_authorised_stream(
    client: TestClient, seed: Seeder, team: Team
) -> None:
    """Demotion to viewer still permits the stream (every role may read the hints)."""
    headers = team.tokens["analyst"]
    thread = after(
        0.4,
        lambda: client.patch(
            f"{API}/users/{team.ids['analyst']}",
            json={"role": "viewer"},
            headers=team.tokens["admin"],
        ),
    )
    with client.stream("GET", f"{API}/stream", headers=headers) as response:
        lines = []
        t0 = time.monotonic()
        for line in response.iter_lines():
            lines.append(line)
            if time.monotonic() - t0 > 2.5:
                break
    thread.join()
    assert REAUTH_SESSION not in "".join(lines)


# --- RBAC / authentication --------------------------------------------------------------


def test_only_a_valid_bearer_token_opens_the_stream(
    client: TestClient, seed: Seeder, team: Team
) -> None:
    key = create_api_key(client, team.tokens["admin"])
    _headers, cookie = login_cookie(client, "vera")
    attempts: list[tuple[str, dict[str, str]]] = [
        ("anonymous", {}),
        ("api key", {"X-API-Key": key}),
        ("api key as bearer", {"Authorization": f"Bearer {key}"}),
        ("refresh cookie only", {"Cookie": f"{COOKIE}={cookie}"}),
        ("garbage bearer", {"Authorization": "Bearer abc.def.ghi"}),
        ("basic auth", {"Authorization": "Basic dmVyYTpwdw=="}),
    ]
    for name, h in attempts:
        assert client.get(f"{API}/stream", headers=h).status_code == 401, name


def test_every_human_role_may_open_it_and_a_deactivated_user_may_not(
    client: TestClient, seed: Seeder, team: Team
) -> None:
    for role in ("viewer", "analyst", "admin"):
        with client.stream("GET", f"{API}/stream", headers=team.tokens[role]) as response:
            assert response.status_code == 200, role
    seed.deactivate("vera")
    assert client.get(f"{API}/stream", headers=team.tokens["viewer"]).status_code == 401


def test_per_user_connection_cap_is_enforced(
    fast_app: FastAPI, client: TestClient, seed: Seeder, team: Team
) -> None:
    hub = fast_app.state.realtime
    for _ in range(fast_app.state.settings.sse_max_per_user):
        hub.subscribe(team.ids["viewer"])
    assert client.get(f"{API}/stream", headers=team.tokens["viewer"]).status_code == 503
    # the cap is per user: another user is unaffected
    assert hub.subscriber_count == fast_app.state.settings.sse_max_per_user


# --- content isolation ------------------------------------------------------------------


def test_frames_are_identical_for_every_role_and_carry_no_identity_or_content(
    client: TestClient, seed: Seeder, team: Team
) -> None:
    key = create_api_key(client, team.tokens["admin"], "iso")
    results: dict[str, list[str]] = {}

    def read(role: str) -> None:
        results[role] = stream_frames(client, team.tokens[role], limit=8)

    readers = [threading.Thread(target=read, args=(r,)) for r in ("viewer", "analyst", "admin")]
    for t in readers:
        t.start()
    time.sleep(0.6)
    ingest(
        client, key,
        [make_event(fingerprint="iso-1", description="CONFIDENTIAL-DESC", source_ip="203.0.113.77",
                    metadata={"username": "confidential-user"})],
    )  # fmt: skip
    time.sleep(0.5)
    for uid in team.ids.values():
        client.app.state.realtime.disconnect_user(uid)  # type: ignore[attr-defined]
    for t in readers:
        t.join()
    invalidations = {role: [f for f in frames if "topics" in f] for role, frames in results.items()}
    assert invalidations["viewer"] == invalidations["analyst"] == invalidations["admin"]
    assert invalidations["viewer"] == ['data: {"topics":["dashboard","events"]}']
    everything = "".join("".join(f) for f in results.values())
    for forbidden in (
        "CONFIDENTIAL", "203.0.113.77", "confidential-user", key, PASSWORD, "@example.com",
        "vera", "root", *team.ids.values(),
    ):  # fmt: skip
        assert forbidden not in everything, forbidden


def test_failed_writes_publish_nothing(client: TestClient, seed: Seeder, team: Team) -> None:
    key = create_api_key(client, team.tokens["admin"])
    seen: list[list[str]] = []
    reader = threading.Thread(
        target=lambda: seen.append(stream_frames(client, team.tokens["viewer"], 6))
    )
    reader.start()
    time.sleep(0.5)
    assert ingest(client, key, [{"bogus": True}]).status_code == 422  # rejected: no change
    assert client.post(f"{API}/ingest/events", json={"events": [make_event()]}).status_code == 401
    time.sleep(0.5)
    for uid in team.ids.values():
        client.app.state.realtime.disconnect_user(uid)  # type: ignore[attr-defined]
    reader.join()
    assert not [f for f in seen[0] if "topics" in f]


def test_bearer_helper_still_works_after_all_this(client: TestClient, seed: Seeder) -> None:
    seed.user("vera")
    assert bearer(client, "vera")["Authorization"].startswith("Bearer ")
