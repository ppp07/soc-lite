"""The sender: response classification and the real urllib transport over loopback sockets."""

import contextlib
import json
import shutil
import socket
import ssl
import subprocess
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from soc_collector.config import ServerConfig
from soc_collector.secrets import Secret
from soc_collector.sender import (
    MAX_BODY_BYTES,
    Disposition,
    EventSender,
    FailureKind,
    HttpClass,
    HttpResponse,
    TransportError,
    UrllibTransport,
    http_class,
)
from tests.conftest import FAKE_KEY
from tests.delivery_support import FakeServer, reply, result_body, server_config


def events(count: int) -> list[dict[str, Any]]:
    return [{"fingerprint": f"lc1:{i}", "description": "x"} for i in range(count)]


def sender_with(response: HttpResponse | Exception) -> EventSender:
    server = FakeServer()
    server.script = [response]
    return EventSender(server_config(), transport=server)


# --- classification --------------------------------------------------------------------------

CASES: list[tuple[HttpResponse | Exception, Disposition, FailureKind | None]] = [
    (reply(201, result_body(accepted=3)), Disposition.ACK, None),
    (reply(201, result_body(accepted=1, duplicates=2)), Disposition.ACK, None),
    (
        reply(201, {"accepted": 3, "duplicates": 0, "rejected": 0, "errors": []}),
        Disposition.ACK,
        None,
    ),
    (
        reply(207, result_body(accepted=2, failed=1)),
        Disposition.RETRY,
        FailureKind.PARTIAL_STORAGE_FAILURE,
    ),
    (
        reply(207, result_body(accepted=2, rejected=1)),
        Disposition.PERMANENT,
        FailureKind.EVENTS_REJECTED,
    ),
    (
        reply(207, result_body(rejected=1, failed=2)),
        Disposition.PERMANENT,
        FailureKind.EVENTS_REJECTED,
    ),
    (reply(422, result_body(rejected=3)), Disposition.PERMANENT, FailureKind.EVENTS_REJECTED),
    (reply(413, {}), Disposition.SPLIT, FailureKind.PAYLOAD_TOO_LARGE),
    (reply(429, {}), Disposition.RETRY, FailureKind.RATE_LIMITED),
    (reply(408, {}), Disposition.RETRY, FailureKind.TIMEOUT),
    (reply(500, {}), Disposition.RETRY, FailureKind.SERVER_ERROR),
    (reply(503, result_body(failed=3)), Disposition.RETRY, FailureKind.SERVER_ERROR),
    (reply(401, {}), Disposition.PERMANENT, FailureKind.AUTH_REJECTED),
    (reply(403, {}), Disposition.PERMANENT, FailureKind.AUTH_REJECTED),
    (reply(404, {}), Disposition.PERMANENT, FailureKind.CLIENT_ERROR),
    (reply(301, b""), Disposition.PERMANENT, FailureKind.REDIRECT),
    (reply(200, {}), Disposition.UNCERTAIN, FailureKind.UNEXPECTED_STATUS),
    (TransportError(FailureKind.TIMEOUT), Disposition.RETRY, FailureKind.TIMEOUT),
    (TransportError(FailureKind.NETWORK), Disposition.RETRY, FailureKind.NETWORK),
    (TransportError(FailureKind.TLS), Disposition.UNCERTAIN, FailureKind.TLS),
]


@pytest.mark.parametrize(("response", "disposition", "kind"), CASES)
def test_classification(
    response: HttpResponse | Exception, disposition: Disposition, kind: FailureKind | None
) -> None:
    result = sender_with(response).attempt(events(3))
    assert result.disposition is disposition
    assert result.kind is kind


def test_the_ack_reports_the_server_counts() -> None:
    result = sender_with(reply(201, result_body(accepted=1, duplicates=2))).attempt(events(3))
    assert (result.accepted, result.duplicates) == (1, 2)
    assert result.http is HttpClass.SUCCESS


def test_status_classes_are_a_closed_vocabulary() -> None:
    assert [http_class(s) for s in (None, 100, 201, 302, 404, 503, 999)] == [
        HttpClass.NONE,
        HttpClass.INFORMATIONAL,
        HttpClass.SUCCESS,
        HttpClass.REDIRECT,
        HttpClass.CLIENT,
        HttpClass.SERVER,
        HttpClass.OTHER,
    ]


def test_request_shape_and_header() -> None:
    server = FakeServer()
    EventSender(server_config(), transport=server).attempt(events(2))
    request = server.requests[0]
    assert request.headers["X-API-Key"] == FAKE_KEY
    assert request.headers["Content-Type"] == "application/json"
    assert [e["fingerprint"] for e in request.events] == ["lc1:0", "lc1:1"]


@pytest.mark.parametrize("count", [0, 501])
def test_batch_limits(count: int) -> None:
    with pytest.raises(ValueError, match="1 to 500"):
        EventSender(server_config(), transport=FakeServer()).attempt(events(count))


def test_a_batch_of_500_is_accepted() -> None:
    server = FakeServer()
    result = EventSender(server_config(), transport=server).attempt(events(500))
    assert result.disposition is Disposition.ACK
    assert len(server.requests[0].events) == 500


def test_a_body_over_the_limit_is_split_locally_without_sending() -> None:
    server = FakeServer()
    big = [{"fingerprint": "a", "description": "y" * (MAX_BODY_BYTES // 2 + 10)}] * 2
    result = EventSender(server_config(), transport=server).attempt(big)
    assert result.disposition is Disposition.SPLIT
    assert result.http is HttpClass.NONE
    assert server.requests == []


def test_rejection_fields_come_from_a_fixed_vocabulary() -> None:
    body = result_body(rejected=1)
    body["errors"] = [
        {
            "index": 0,
            "errors": [{"loc": ["metadata", "x"], "msg": "m"}, {"loc": ["evil"], "msg": "m"}],
        }
    ]
    result = sender_with(reply(207, body)).attempt(events(1))
    assert result.rejected_fields == ("metadata", "other")


def test_no_result_or_error_carries_the_key() -> None:
    results = [sender_with(r).attempt(events(1)) for r, _, _ in CASES[:5]]
    assert all(FAKE_KEY not in repr(r) for r in results)
    assert FAKE_KEY not in repr(server_config())
    assert FAKE_KEY not in str(TransportError(FailureKind.NETWORK))


# --- the real transport over loopback --------------------------------------------------------


@contextmanager
def http_server(
    handler: Callable[[BaseHTTPRequestHandler], None], *, tls: tuple[Path, Path] | None = None
) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    seen: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            seen.append({"path": self.path, "headers": dict(self.headers), "body": body})
            with contextlib.suppress(OSError):  # the client may hang up first (by design)
                handler(self)

        def log_message(self, *_: object) -> None:
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    scheme = "http"
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*tls)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"{scheme}://127.0.0.1:{httpd.server_address[1]}", seen
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def send_json(handler: BaseHTTPRequestHandler, status: int, payload: Any, **headers: str) -> None:
    data = json.dumps(payload).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(data)))
    for name, value in headers.items():
        handler.send_header(name.replace("_", "-"), value)
    handler.end_headers()
    handler.wfile.write(data)


def real_sender(url: str, timeout: float = 5.0) -> EventSender:
    config = ServerConfig(url, Secret(FAKE_KEY), allow_insecure_http=True, timeout_seconds=timeout)
    return EventSender(config)


def test_real_http_round_trip() -> None:
    with http_server(lambda h: send_json(h, 201, result_body(accepted=2))) as (url, seen):
        result = real_sender(url).attempt(events(2))
    assert result.disposition is Disposition.ACK
    assert seen[0]["path"] == "/api/v1/ingest/events"
    received = {name.lower(): value for name, value in seen[0]["headers"].items()}
    assert received["x-api-key"] == FAKE_KEY
    assert json.loads(seen[0]["body"])["events"][0]["fingerprint"] == "lc1:0"


def test_real_http_status_codes_and_retry_after() -> None:
    with http_server(lambda h: send_json(h, 429, {}, Retry_After="17")) as (url, _):
        result = real_sender(url).attempt(events(1))
    assert result.kind is FailureKind.RATE_LIMITED
    assert result.retry_after == 17


def test_redirects_are_never_followed() -> None:
    with http_server(lambda h: send_json(h, 201, result_body(accepted=1))) as (target, target_seen):

        def redirect(h: BaseHTTPRequestHandler) -> None:
            h.send_response(307)
            h.send_header("Location", target + "/api/v1/ingest/events")
            h.send_header("Content-Length", "0")
            h.end_headers()

        with http_server(redirect) as (url, seen):
            result = real_sender(url).attempt(events(1))
    assert result.disposition is Disposition.PERMANENT
    assert result.kind is FailureKind.REDIRECT
    assert len(seen) == 1
    assert target_seen == []  # the key never reached the redirect target


def test_a_slow_server_times_out() -> None:
    release = threading.Event()

    def stall(_: BaseHTTPRequestHandler) -> None:
        release.wait(timeout=5)

    with http_server(stall) as (url, _):
        try:
            result = real_sender(url, timeout=1).attempt(events(1))
        finally:
            release.set()
    assert result.disposition is Disposition.RETRY
    assert result.kind is FailureKind.TIMEOUT


def test_a_refused_connection_is_a_network_failure() -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    result = real_sender(f"http://127.0.0.1:{port}").attempt(events(1))
    assert result.disposition is Disposition.RETRY
    assert result.kind is FailureKind.NETWORK


def test_an_oversized_response_is_not_trusted() -> None:
    def huge(h: BaseHTTPRequestHandler) -> None:
        data = b"x" * (1024 * 1024)
        h.send_response(201)
        h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        h.wfile.write(data)

    with http_server(huge) as (url, _):
        result = real_sender(url).attempt(events(1))
    assert result.kind is FailureKind.MALFORMED_RESPONSE


def test_a_connection_closed_mid_response_is_a_retryable_network_failure() -> None:
    def cut(h: BaseHTTPRequestHandler) -> None:
        h.send_response(201)
        h.send_header("Content-Length", "500")
        h.end_headers()
        h.wfile.write(b'{"acc')
        h.wfile.flush()
        h.connection.shutdown(socket.SHUT_RDWR)

    with http_server(cut) as (url, _):
        result = real_sender(url).attempt(events(1))
    assert result.disposition is Disposition.RETRY
    assert result.kind is FailureKind.NETWORK


def test_https_to_a_plain_http_server_fails_without_falling_back() -> None:
    with http_server(lambda h: send_json(h, 201, result_body(accepted=1))) as (url, seen):
        config = ServerConfig(
            url.replace("http://", "https://"),
            Secret(FAKE_KEY),
            allow_insecure_http=False,
            timeout_seconds=3,
        )
        result = EventSender(config).attempt(events(1))
    assert result.disposition in (Disposition.UNCERTAIN, Disposition.RETRY)
    assert seen == []  # the request (and the key) never went out in clear text


@pytest.fixture
def self_signed(tmp_path: Path) -> tuple[Path, Path]:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl is not available to create a test certificate")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(  # noqa: S603 - fixed arguments, throwaway test certificate
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
         "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
         "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )  # fmt: skip
    return cert, key


def test_an_untrusted_certificate_is_rejected_and_the_key_is_not_sent(
    self_signed: tuple[Path, Path],
) -> None:
    with http_server(lambda h: send_json(h, 201, result_body(accepted=1)), tls=self_signed) as (
        url,
        seen,
    ):
        config = ServerConfig(url, Secret(FAKE_KEY), allow_insecure_http=False, timeout_seconds=5)
        result = EventSender(config).attempt(events(1))
    assert result.kind is FailureKind.TLS
    assert result.disposition is Disposition.UNCERTAIN  # bounded retries, then a halt
    assert seen == []  # verification failed before any request was sent


def test_the_transport_verifies_certificates_and_host_names() -> None:
    context = UrllibTransport().tls_context
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
