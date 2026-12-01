"""``GET /stream``: Server-Sent Events carrying invalidation hints (never data).

Authenticated with the normal bearer token (the browser uses ``fetch``, not ``EventSource``,
so no credential ever appears in a URL). The stream is bounded by the access token's own
expiry and re-checks the user on every heartbeat, so deactivation, demotion below viewer or a
password change end it within one heartbeat. The client then refreshes its token and
reconnects.
"""

import json
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from app.core.config import Settings
from app.core.deps import get_app_settings
from app.core.errors import ServiceUnavailableError
from app.core.security import TokenClaims
from app.modules.auth.deps import get_access_claims, require_role
from app.modules.realtime.hub import CapacityError, RealtimeHub, Subscription, Topic
from app.modules.users.deps import get_users_service
from app.modules.users.schemas import Role, UserRecord
from app.modules.users.service import UsersService

router = APIRouter(tags=["realtime"])

STREAM_HEADERS = {
    "Cache-Control": "no-store",
    "X-Accel-Buffering": "no",  # tell nginx not to buffer the stream
    "Connection": "keep-alive",
}


def _frame(event: str, data: dict[str, object]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


async def event_stream(
    sub: Subscription,
    *,
    heartbeat: float,
    deadline: datetime,
    still_valid: Callable[[], Awaitable[bool]],
    disconnected: Callable[[], Awaitable[bool]],
) -> AsyncIterator[str]:
    """Frames until the token expires, the user is no longer valid, or the client leaves."""
    try:
        yield _frame("ready", {"heartbeat_seconds": heartbeat})
        while True:
            remaining = (deadline - datetime.now(UTC)).total_seconds()
            if remaining <= 0:
                yield _frame("reauth", {"reason": "token_expired"})
                return
            batch = await sub.next_batch(min(heartbeat, remaining))
            if sub.terminated:
                yield _frame("reauth", {"reason": "session_changed"})
                return
            if await disconnected():
                return
            if not await still_valid():
                yield _frame("reauth", {"reason": "session_changed"})
                return
            if batch is None:
                yield ": keepalive\n\n"
            else:
                yield _frame("invalidate", {"topics": sorted(t.value for t in batch)})
    finally:
        sub.close()


@router.get("/stream", summary="Server-Sent Events: invalidation hints for live views")
async def stream(
    request: Request,
    user: Annotated[UserRecord, Depends(require_role(Role.VIEWER))],
    claims: Annotated[TokenClaims, Depends(get_access_claims)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    users: Annotated[UsersService, Depends(get_users_service)],
) -> StreamingResponse:
    hub: RealtimeHub = request.app.state.realtime
    try:
        sub = hub.subscribe(user.id)
    except CapacityError:
        raise ServiceUnavailableError("Too many live connections. Try again shortly.") from None

    async def still_valid() -> bool:
        current = await users.get_active_user(user.id)
        if current is None or not current.role.satisfies(Role.VIEWER):
            return False
        changed = current.tokens_valid_from
        return changed is None or claims.issued_at > changed.replace(microsecond=0)

    return StreamingResponse(
        event_stream(
            sub,
            heartbeat=settings.sse_heartbeat_seconds,
            deadline=claims.expires_at,
            still_valid=still_valid,
            disconnected=request.is_disconnected,
        ),
        media_type="text/event-stream",
        headers=STREAM_HEADERS,
    )


__all__ = ["Topic", "event_stream", "router"]
