"""HTTP delivery to ``POST /api/v1/ingest/events``: one attempt, classified.

``EventSender.attempt`` sends one batch exactly once and says what the answer means. It never
sleeps, retries or touches a checkpoint: the pipeline owns scheduling and commits, so the rule
"a batch counts only when the server confirmed it" lives in one place (``AttemptResult``).

Confirmation is strict. Only a ``201`` whose JSON body accounts for every event as stored or
already stored confirms a batch (a ``207`` never does: something was not stored). A timeout, a
dropped connection, a proxy page, an unparsable body or counts that do not add up are
*uncertain*, and uncertain means "not delivered, send again": the fingerprints are stable, so
the backend's deduplication makes the repeat harmless.

Security: HTTPS certificate and host name verification use the platform defaults and cannot be
turned off here. Redirects are never followed (the API key would travel to wherever the
response points). The key appears only in the request header handed to the transport and is
never part of any result, exception or log line.
"""

import http.client
import json
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol

from soc_collector import __version__
from soc_collector.config import SERVER_MAX_BATCH, ServerConfig
from soc_collector.retry import parse_retry_after

MAX_BODY_BYTES = 900_000  # below the backend's default 1 MiB limit; larger batches are split
MAX_RESPONSE_BYTES = 256 * 1024  # a response is a few hundred bytes; more is not our server
_EVENT_FIELD_NAMES = frozenset(
    {
        "timestamp", "category", "action", "outcome", "severity", "description",
        "source_ip", "destination_ip", "source_app", "metadata", "raw", "fingerprint",
    }
)  # fmt: skip
MAX_REJECTION_FIELDS = 8
_COUNT_FIELDS = ("accepted", "duplicates", "rejected", "failed")


class FailureKind(StrEnum):
    """Why a delivery attempt did not confirm. A closed set: also the metric label vocabulary."""

    NETWORK = "network"  # connection refused/reset/closed, DNS failure
    TIMEOUT = "timeout"
    TLS = "tls"  # certificate or handshake failure; never retried insecurely
    RATE_LIMITED = "rate_limited"  # 429
    SERVER_ERROR = "server_error"  # 5xx (including 503 "nothing stored")
    PARTIAL_STORAGE_FAILURE = "partial_storage_failure"  # 207 with valid events not stored
    MALFORMED_RESPONSE = "malformed_response"
    UNEXPECTED_STATUS = "unexpected_status"  # a 1xx/200/202/204 that is not our ingest answer
    AUTH_REJECTED = "auth_rejected"  # 401/403
    EVENTS_REJECTED = "events_rejected"  # 422 or 207 with rejected events
    CLIENT_ERROR = "client_error"  # any other 4xx
    REDIRECT = "redirect"  # 3xx
    PAYLOAD_TOO_LARGE = "payload_too_large"  # 413, or a batch over the body limit
    CHECKPOINT_WRITE = "checkpoint_write_failed"  # local: the server confirmed, the disk did not
    COMMIT_PROTOCOL = "commit_protocol_error"  # local: a bug; delivery halts
    MAPPER_ERROR = "mapper_error"  # local: an unexpected exception mapping a line; delivery halts


class Disposition(StrEnum):
    ACK = "ack"  # the server stored (or already had) every event
    RETRY = "retry"  # transient: same batch again, later
    UNCERTAIN = "uncertain"  # may have been stored, may not: retry, but escalate to a halt
    PERMANENT = "permanent"  # retrying cannot help: halt
    SPLIT = "split"  # the batch is too large: send it in smaller pieces


class HttpClass(StrEnum):
    """Bounded status vocabulary for metrics (never the exact code)."""

    INFORMATIONAL = "1xx"
    SUCCESS = "2xx"
    REDIRECT = "3xx"
    CLIENT = "4xx"
    SERVER = "5xx"
    OTHER = "other"
    NONE = "none"  # no response arrived


def http_class(status: int | None) -> HttpClass:
    if status is None:
        return HttpClass.NONE
    return {
        1: HttpClass.INFORMATIONAL,
        2: HttpClass.SUCCESS,
        3: HttpClass.REDIRECT,
        4: HttpClass.CLIENT,
        5: HttpClass.SERVER,
    }.get(status // 100, HttpClass.OTHER)


@dataclass(frozen=True, slots=True)
class AttemptResult:
    disposition: Disposition
    kind: FailureKind | None = None
    http: HttpClass = HttpClass.NONE
    retry_after: float | None = None  # seconds, already capped
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    failed: int = 0
    # Names of the event fields the server objected to (from a fixed vocabulary), so an operator
    # can tell a configuration problem (``source_app``) from a bug, without echoing any content.
    rejected_fields: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]  # lower-case names
    body: bytes
    body_truncated: bool = False


class TransportError(Exception):
    """No usable response. Carries a kind only: never a URL, header or exception text."""

    def __init__(self, kind: FailureKind) -> None:
        super().__init__(kind.value)
        self.kind = kind


class Transport(Protocol):
    def post(
        self, url: str, headers: Mapping[str, str], body: bytes, timeout: float
    ) -> HttpResponse: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any, **__: Any) -> None:
        return None  # urllib then reports the 3xx itself, and the sender treats it as an error


class UrllibTransport:
    """Standard-library transport: platform trust store, verified certificates, no redirects."""

    def __init__(self) -> None:
        # Platform trust store, certificate and host name verification on (the defaults).
        self.tls_context = ssl.create_default_context()
        self._opener = urllib.request.build_opener(
            _NoRedirect(), urllib.request.HTTPSHandler(context=self.tls_context)
        )

    def post(
        self, url: str, headers: Mapping[str, str], body: bytes, timeout: float
    ) -> HttpResponse:
        request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")  # noqa: S310 - scheme validated by config
        try:
            with self._opener.open(request, timeout=timeout) as response:
                return self._read(response.status, response.headers, response)
        except urllib.error.HTTPError as error:  # a response with an error status
            try:
                return self._read(error.code, error.headers, error)
            finally:
                error.close()
        except TimeoutError:
            raise TransportError(FailureKind.TIMEOUT) from None
        except ssl.SSLError:
            raise TransportError(FailureKind.TLS) from None
        except urllib.error.URLError as error:
            raise TransportError(_kind_of(error.reason)) from None
        except (OSError, http.client.HTTPException):
            raise TransportError(FailureKind.NETWORK) from None

    @staticmethod
    def _read(status: int, headers: Any, stream: Any) -> HttpResponse:
        try:
            data = stream.read(MAX_RESPONSE_BYTES + 1)
        except TimeoutError:
            raise TransportError(FailureKind.TIMEOUT) from None
        except (OSError, http.client.HTTPException):
            raise TransportError(FailureKind.NETWORK) from None
        lowered = {str(k).lower(): str(v) for k, v in headers.items()}
        declared = lowered.get("content-length", "")
        if (
            len(data) <= MAX_RESPONSE_BYTES
            and declared.isascii()
            and declared.isdigit()
            and len(data) < int(declared)
        ):
            raise TransportError(FailureKind.NETWORK)  # the connection died mid-body
        return HttpResponse(
            status, lowered, data[:MAX_RESPONSE_BYTES], len(data) > MAX_RESPONSE_BYTES
        )


def _kind_of(reason: object) -> FailureKind:
    if isinstance(reason, TimeoutError):
        return FailureKind.TIMEOUT
    if isinstance(reason, ssl.SSLError):
        return FailureKind.TLS
    return FailureKind.NETWORK


def _reject_constant(_: str) -> None:
    raise ValueError


def _count(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 1_000_000:
        return None
    return value


class EventSender:
    def __init__(
        self,
        server: ServerConfig,
        *,
        transport: Transport | None = None,
        max_retry_after: float = 300.0,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._server = server
        self._transport: Transport = transport if transport is not None else UrllibTransport()
        self._max_retry_after = max_retry_after
        self._now = now or (lambda: datetime.now(UTC))

    def attempt(self, events: Sequence[Mapping[str, Any]]) -> AttemptResult:
        """Send one batch once and classify the outcome."""
        if not 1 <= len(events) <= SERVER_MAX_BATCH:
            msg = f"a batch holds 1 to {SERVER_MAX_BATCH} events"
            raise ValueError(msg)
        body = json.dumps({"events": list(events)}, separators=(",", ":"), allow_nan=False).encode(
            "ascii"
        )  # ensure_ascii escapes everything: the body is pure ASCII JSON
        if len(body) > MAX_BODY_BYTES:
            return AttemptResult(Disposition.SPLIT, FailureKind.PAYLOAD_TOO_LARGE)
        headers = {
            "X-API-Key": self._server.api_key.reveal(),
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"soc-collector/{__version__}",
        }
        try:
            response = self._transport.post(
                self._server.ingest_url, headers, body, self._server.timeout_seconds
            )
        except TransportError as error:
            disposition = (
                Disposition.UNCERTAIN if error.kind is FailureKind.TLS else Disposition.RETRY
            )
            return AttemptResult(disposition, error.kind)
        return self._interpret(response, len(events))

    # --- interpretation ----------------------------------------------------------------------

    def _interpret(self, response: HttpResponse, total: int) -> AttemptResult:
        status = response.status
        cls = http_class(status)
        retry_after = parse_retry_after(
            response.headers.get("retry-after"), now=self._now(), cap=self._max_retry_after
        )

        def result(disposition: Disposition, kind: FailureKind, **counts: Any) -> AttemptResult:
            return AttemptResult(disposition, kind, cls, retry_after, **counts)

        if status in (201, 207):
            return self._interpret_ingest(response, total, cls, retry_after)
        if status == 413:
            return result(Disposition.SPLIT, FailureKind.PAYLOAD_TOO_LARGE)
        if status == 429:
            return result(Disposition.RETRY, FailureKind.RATE_LIMITED)
        if status == 408:
            return result(Disposition.RETRY, FailureKind.TIMEOUT)
        if status in (401, 403):
            return result(Disposition.PERMANENT, FailureKind.AUTH_REJECTED)
        if status == 422:
            counts = _rejected_counts(response, total)
            return result(Disposition.PERMANENT, FailureKind.EVENTS_REJECTED, **counts)
        if 500 <= status <= 599:
            return result(Disposition.RETRY, FailureKind.SERVER_ERROR)
        if 300 <= status <= 399:
            return result(Disposition.PERMANENT, FailureKind.REDIRECT)
        if 400 <= status <= 499:
            return result(Disposition.PERMANENT, FailureKind.CLIENT_ERROR)
        return result(Disposition.UNCERTAIN, FailureKind.UNEXPECTED_STATUS)

    def _interpret_ingest(
        self, response: HttpResponse, total: int, cls: HttpClass, retry_after: float | None
    ) -> AttemptResult:
        def malformed() -> AttemptResult:
            return AttemptResult(Disposition.UNCERTAIN, FailureKind.MALFORMED_RESPONSE, cls)

        if response.body_truncated:
            return malformed()
        try:
            data = json.loads(response.body, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            return malformed()
        if not isinstance(data, dict):
            return malformed()
        fields = [_count(data.get(name, 0 if name == "failed" else None)) for name in _COUNT_FIELDS]
        if any(value is None for value in fields):
            return malformed()
        accepted, duplicates, rejected, failed = (value or 0 for value in fields)
        # Every event must be accounted for exactly once, or the answer cannot be trusted.
        if accepted + duplicates + rejected + failed != total:
            return malformed()
        if response.status == 201:
            if rejected or failed:
                return malformed()
            return AttemptResult(
                Disposition.ACK, None, cls, accepted=accepted, duplicates=duplicates
            )
        # 207: some events were not stored.
        if rejected:  # invalid events can never be stored by resending: halt, do not skip them
            return AttemptResult(
                Disposition.PERMANENT,
                FailureKind.EVENTS_REJECTED,
                cls,
                accepted=accepted,
                duplicates=duplicates,
                rejected=rejected,
                failed=failed,
                rejected_fields=_rejected_fields(data),
            )
        if failed:  # valid but not stored (storage error): the whole batch is safe to resend
            return AttemptResult(
                Disposition.RETRY,
                FailureKind.PARTIAL_STORAGE_FAILURE,
                cls,
                retry_after,
                accepted=accepted,
                duplicates=duplicates,
                failed=failed,
            )
        return malformed()  # a 207 that reports nothing wrong


def _rejected_fields(data: Mapping[str, Any]) -> tuple[str, ...]:
    """Top-level event field names the server complained about, from the fixed vocabulary only."""
    found: list[str] = []
    errors = data.get("errors")
    if not isinstance(errors, list):
        return ()
    for entry in errors:
        inner = entry.get("errors") if isinstance(entry, dict) else None
        if not isinstance(inner, list):
            continue
        for problem in inner:
            loc = problem.get("loc") if isinstance(problem, dict) else None
            first = loc[0] if isinstance(loc, list) and loc else None
            name = first if first in _EVENT_FIELD_NAMES else "other"
            if name not in found:
                found.append(str(name))
            if len(found) >= MAX_REJECTION_FIELDS:
                return tuple(found)
    return tuple(found)


def _rejected_counts(response: HttpResponse, total: int) -> dict[str, Any]:
    """A 422 whose body is the ingest result says how many were rejected; otherwise all."""
    try:
        data = json.loads(response.body, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return {"rejected": total}
    if isinstance(data, dict) and _count(data.get("rejected")) is not None:
        return {"rejected": data["rejected"], "rejected_fields": _rejected_fields(data)}
    return {"rejected": total}
