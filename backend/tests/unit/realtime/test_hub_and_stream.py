"""Hub, route-to-topic mapping and the SSE generator (no database needed)."""

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest

from app.modules.realtime.hub import CapacityError, RealtimeHub, Topic
from app.modules.realtime.middleware import PublishOnWriteMiddleware, topics_for
from app.modules.realtime.router import event_stream

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


async def test_publish_reaches_every_subscriber_and_coalesces() -> None:
    hub = RealtimeHub()
    a, b = hub.subscribe("u1"), hub.subscribe("u2")
    hub.publish(Topic.ALERTS)
    hub.publish(Topic.DASHBOARD, Topic.ALERTS)  # burst: one pending batch, not two
    assert await a.next_batch(0.1) == frozenset({Topic.ALERTS, Topic.DASHBOARD})
    assert await b.next_batch(0.1) == frozenset({Topic.ALERTS, Topic.DASHBOARD})
    assert await a.next_batch(0.05) is None  # nothing left; no backlog


async def test_subscriber_memory_is_bounded_by_topic_count() -> None:
    hub = RealtimeHub()
    sub = hub.subscribe("u")
    for _ in range(10_000):
        hub.publish(Topic.EVENTS)
    assert sub._pending == {Topic.EVENTS}


async def test_capacity_limits_and_release() -> None:
    hub = RealtimeHub(max_subscribers=3, max_per_user=2)
    s1 = hub.subscribe("a")
    hub.subscribe("a")
    with pytest.raises(CapacityError):
        hub.subscribe("a")  # per-user cap
    hub.subscribe("b")
    with pytest.raises(CapacityError):
        hub.subscribe("c")  # global cap
    s1.close()
    s1.close()  # idempotent
    assert hub.subscriber_count == 2
    hub.subscribe("a")  # slot freed


async def test_closed_subscription_gets_nothing() -> None:
    hub = RealtimeHub()
    sub = hub.subscribe("u")
    sub.close()
    hub.publish(Topic.ALERTS)
    assert await sub.next_batch(0.05) is None


@pytest.mark.parametrize(
    ("method", "path", "expected"),
    [
        ("POST", "/api/v1/ingest/events", {"events", "dashboard"}),
        ("PATCH", "/api/v1/alerts/abc/status", {"alerts", "incidents", "dashboard"}),
        ("POST", "/api/v1/incidents", {"incidents", "alerts", "dashboard"}),
        ("POST", "/api/v1/detection/run", {"alerts", "dashboard"}),
        ("GET", "/api/v1/alerts", set()),  # reads never publish
        ("POST", "/api/v1/auth/login", set()),
        ("POST", "/api/v1/users", set()),
        ("POST", "/api/v1/alerts-lookalike", set()),
        ("POST", "/elsewhere/alerts", set()),
    ],
)
def test_topics_for_route_families(method: str, path: str, expected: set[str]) -> None:
    assert {t.value for t in topics_for(method, path, "/api/v1")} == expected


async def _call(status: int, hub: RealtimeHub, path: str = "/api/v1/alerts/x") -> None:
    async def app(scope, receive, send):  # type: ignore[no-untyped-def]
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def noop(_message):  # type: ignore[no-untyped-def]
        return None

    middleware = PublishOnWriteMiddleware(app, hub=hub, prefix="/api/v1")
    await middleware({"type": "http", "method": "POST", "path": path}, None, noop)  # type: ignore[arg-type]


async def test_middleware_publishes_only_after_success() -> None:
    hub = RealtimeHub()
    sub = hub.subscribe("u")
    await _call(422, hub)
    await _call(403, hub)
    assert await sub.next_batch(0.05) is None
    await _call(200, hub)
    assert await sub.next_batch(0.05) is not None


def _frames(chunks: list[str]) -> list[tuple[str, dict[str, object]]]:
    out = []
    for chunk in chunks:
        if chunk.startswith("event:"):
            head, data = chunk.strip().split("\n")
            out.append((head.removeprefix("event: "), json.loads(data.removeprefix("data: "))))
    return out


async def _true() -> bool:
    return True


async def _false() -> bool:
    return False


async def test_stream_sends_ready_invalidation_and_keepalive() -> None:
    hub = RealtimeHub()
    sub = hub.subscribe("u")
    deadline = datetime.now(UTC) + timedelta(seconds=5)
    gen = event_stream(
        sub, heartbeat=0.05, deadline=deadline, still_valid=_true, disconnected=_false
    )
    first = await gen.__anext__()
    assert _frames([first]) == [("ready", {"heartbeat_seconds": 0.05})]
    assert await gen.__anext__() == ": keepalive\n\n"
    hub.publish(Topic.ALERTS, Topic.DASHBOARD)
    frame = await gen.__anext__()
    while frame.startswith(":"):  # a keepalive may race ahead of the publish
        frame = await gen.__anext__()
    assert _frames([frame]) == [("invalidate", {"topics": ["alerts", "dashboard"]})]
    await gen.aclose()  # type: ignore[attr-defined]
    assert hub.subscriber_count == 0  # unsubscribed on close


async def test_stream_ends_with_reauth_when_token_expires() -> None:
    hub = RealtimeHub()
    gen = event_stream(
        hub.subscribe("u"),
        heartbeat=10,
        deadline=datetime.now(UTC) + timedelta(milliseconds=150),
        still_valid=_true,
        disconnected=_false,
    )
    chunks = [c async for c in gen]
    assert _frames(chunks)[-1] == ("reauth", {"reason": "token_expired"})
    assert hub.subscriber_count == 0


async def test_stream_ends_when_user_is_no_longer_valid() -> None:
    hub = RealtimeHub()
    gen = event_stream(
        hub.subscribe("u"),
        heartbeat=0.05,
        deadline=datetime.now(UTC) + timedelta(seconds=5),
        still_valid=_false,
        disconnected=_false,
    )
    chunks = [c async for c in gen]
    assert _frames(chunks)[-1] == ("reauth", {"reason": "session_changed"})
    assert hub.subscriber_count == 0


async def test_stream_stops_and_unsubscribes_when_client_disconnects() -> None:
    hub = RealtimeHub()
    gen = event_stream(
        hub.subscribe("u"),
        heartbeat=0.05,
        deadline=datetime.now(UTC) + timedelta(seconds=5),
        still_valid=_true,
        disconnected=_true,
    )
    chunks = await asyncio.wait_for(_collect(gen), 2)
    assert _frames(chunks) == [("ready", {"heartbeat_seconds": 0.05})]
    assert hub.subscriber_count == 0


async def _collect(gen: AsyncIterator[str]) -> list[str]:
    return [c async for c in gen]


async def test_periodic_detection_publishes_only_when_alerts_changed() -> None:
    from types import SimpleNamespace

    from app.modules.detection.runner import run_periodically

    runs = iter(
        [
            SimpleNamespace(alerts_created=0, alerts_updated=0),
            SimpleNamespace(alerts_created=1, alerts_updated=0),
        ]
    )

    class Service:
        async def run(self) -> object:
            return next(runs)

    published: list[int] = []
    task = asyncio.create_task(
        run_periodically(Service(), 0, asyncio.Lock(), on_alerts=lambda: published.append(1))  # type: ignore[arg-type]
    )
    await asyncio.sleep(0.2)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert published == [1]  # the quiet run published nothing
