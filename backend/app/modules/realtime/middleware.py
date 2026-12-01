"""Publishes an invalidation hint after a *successful* write.

Pure ASGI (no response buffering). Only the outcome and the route family are inspected, never
bodies, so nothing sensitive can reach the hub. Existing services are untouched.
"""

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.modules.realtime.hub import RealtimeHub, Topic

_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# route family (after the API prefix) -> topics that may have changed
_FAMILIES: dict[str, tuple[Topic, ...]] = {
    "ingest": (Topic.EVENTS, Topic.DASHBOARD),
    "alerts": (Topic.ALERTS, Topic.INCIDENTS, Topic.DASHBOARD),
    "detection": (Topic.ALERTS, Topic.DASHBOARD),
    "incidents": (Topic.INCIDENTS, Topic.ALERTS, Topic.DASHBOARD),
}


def topics_for(method: str, path: str, prefix: str) -> tuple[Topic, ...]:
    if method not in _WRITES or not path.startswith(prefix + "/"):
        return ()
    family = path[len(prefix) + 1 :].split("/", 1)[0]
    return _FAMILIES.get(family, ())


class PublishOnWriteMiddleware:
    def __init__(self, app: ASGIApp, *, hub: RealtimeHub, prefix: str) -> None:
        self.app = app
        self._hub = hub
        self._prefix = prefix

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        topics = topics_for(scope["method"], scope["path"], self._prefix)
        if not topics:
            await self.app(scope, receive, send)
            return
        status = 500

        async def send_wrapper(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            if status < 400:
                self._hub.publish(*topics)
