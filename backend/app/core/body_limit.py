"""Request body size limits, enforced before the body is parsed or buffered in full.

Both the declared ``Content-Length`` and the bytes actually received are checked, so a lying
or chunked client cannot bypass the limit. Oversized requests get a 413 problem document.
"""

from http import HTTPStatus

from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.errors import problem_response

_BODY_METHODS = {"POST", "PUT", "PATCH"}


class _BodyTooLargeError(Exception):
    pass


class BodySizeLimitMiddleware:
    def __init__(
        self, app: ASGIApp, *, default_limit: int, path_limits: dict[str, int] | None = None
    ) -> None:
        self.app = app
        self.default_limit = default_limit
        self.path_limits = path_limits or {}

    def _limit_for(self, path: str) -> int:
        for prefix, limit in self.path_limits.items():
            if path == prefix or path.startswith(prefix + "/"):
                return limit
        return self.default_limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] not in _BODY_METHODS:
            await self.app(scope, receive, send)
            return

        limit = self._limit_for(scope["path"])
        headers = dict(scope["headers"])
        declared = headers.get(b"content-length")
        if declared is not None and not declared.isdigit():
            response = problem_response(
                Request(scope),
                status_code=HTTPStatus.BAD_REQUEST,
                slug="bad-request",
                title="Bad Request",
                detail="Invalid Content-Length header.",
            )
            await response(scope, receive, send)
            return
        if declared is not None and int(declared) > limit:
            await self._reject(scope, receive, send, limit)
            return

        received = 0
        exceeded = False
        replaced = False

        async def counting_receive() -> Message:
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    exceeded = True
                    raise _BodyTooLargeError
            return message

        async def guarded_send(message: Message) -> None:
            # FastAPI turns body-read errors into its own 400. Once the limit was hit, swap
            # whatever the app tries to answer with a proper 413 and drop the rest.
            nonlocal replaced
            if not exceeded:
                await send(message)
            elif not replaced:
                replaced = True
                await self._reject(scope, receive, send, limit)

        try:
            await self.app(scope, counting_receive, guarded_send)
        except _BodyTooLargeError:
            if not replaced:
                await self._reject(scope, receive, send, limit)

    @staticmethod
    async def _reject(scope: Scope, receive: Receive, send: Send, limit: int) -> None:
        response = problem_response(
            Request(scope),
            status_code=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            slug="payload-too-large",
            title="Payload too large",
            detail=f"Request body must not exceed {limit} bytes.",
        )
        await response(scope, receive, send)
