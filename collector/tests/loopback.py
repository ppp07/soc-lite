"""Isolated loopback test servers and config helpers for runner tests.

``LoopbackIngest`` is a real HTTP server on 127.0.0.1 (ephemeral port) that behaves like the
ingest endpoint: it checks the API key, de-duplicates by fingerprint and answers 201 with counts.
It can be told to answer a fixed status, or to hold a request until released (to test shutdown
during an HTTP request). It touches nothing outside the test process.
"""

import json
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from soc_collector.config import Config, parse_config
from soc_collector.secrets import ENV_API_KEY
from tests.conftest import FAKE_KEY, base_config

HOST_IP = "198.51.100.7"


class LoopbackIngest:
    def __init__(self, *, store_before_hold: bool = False) -> None:
        self.stored: dict[str, dict[str, Any]] = {}
        self.requests: list[list[str]] = []  # fingerprints per request, in arrival order
        self.status_override: int | None = None
        self.hold: threading.Event | None = None  # set to a fresh Event to hold requests
        self.arrived = threading.Event()
        self.store_before_hold = store_before_hold
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length))
                events = body["events"]
                key = {k.lower(): v for k, v in self.headers.items()}.get("x-api-key")
                if key != FAKE_KEY:
                    self._send(401, {"detail": "bad key"})
                    return
                with outer._lock:
                    outer.requests.append([e["fingerprint"] for e in events])
                    override = outer.status_override
                    hold = outer.hold
                if override is not None:
                    self._send(override, {"detail": "scripted"})
                    return
                already = (0, 0)
                if hold is not None:
                    if outer.store_before_hold:
                        already = outer._store(events)  # accepted, then the answer is held back
                    outer.arrived.set()
                    hold.wait(timeout=30)
                accepted, duplicates = already
                if not outer.store_before_hold or hold is None:
                    accepted, duplicates = outer._store(events)
                self._send(
                    201,
                    {"accepted": accepted, "duplicates": duplicates, "rejected": 0, "failed": 0,
                     "errors": [], "errors_truncated": False},
                )  # fmt: skip

            def _send(self, status: int, payload: Any) -> None:
                data = json.dumps(payload).encode()
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass  # the client went away (a killed or forced-out collector)

            def log_message(self, *_: object) -> None:
                pass

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def _store(self, events: list[dict[str, Any]]) -> tuple[int, int]:
        accepted = duplicates = 0
        with self._lock:
            for event in events:
                if event["fingerprint"] in self.stored:
                    duplicates += 1
                else:
                    self.stored[event["fingerprint"]] = event
                    accepted += 1
        return accepted, duplicates

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._httpd.server_address[1]}"

    def __enter__(self) -> "LoopbackIngest":
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        if self.hold is not None:
            self.hold.set()
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


def wait_until(
    condition: Callable[[], bool], timeout: float = 10.0, interval: float = 0.02
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(interval)
    return condition()


def source_attached(state_dir: Path, log: Path) -> bool:
    """True once the collector has attached to ``log`` and recorded where it starts reading.

    ``lifecycle == running`` and ``delivery_status.json`` are published *before* the tailer's first
    poll. With no checkpoint and ``from_start = false`` a source starts at the end of the file as it
    is when the tailer attaches, so a line appended between those two moments is treated as old and
    never sent. Tests that append lines must therefore wait for this, not for the status file. The
    checkpoint is written (atomically, write-ahead) at attach time, and it is safe to read while the
    collector runs because it is replaced with ``os.replace``.
    """
    try:
        document = json.loads((state_dir / "checkpoint.json").read_text())
    except (OSError, ValueError):
        return False
    sources = document.get("sources") if isinstance(document, dict) else None
    return isinstance(sources, dict) and str(log) in sources


def config_data(
    tmp_path: Path, url: str = "https://soc.example.org", **overrides: Any
) -> dict[str, Any]:
    data = base_config(
        server={"url": url, "timeout_seconds": 5},
        collector={"state_dir": str(tmp_path / "state"), "host_ip": HOST_IP},
        options={"flush_interval_seconds": 0.1, "batch_size": 10},
        retry={"max_attempts": 3, "base_delay_seconds": 0.05, "max_delay_seconds": 1, "jitter": 0},
        sources=[{"path": str(tmp_path / "logs" / "auth.log"), "timestamp_timezone": "UTC"}],
    )
    data.update(overrides)
    return data


def make_config(tmp_path: Path, url: str = "https://soc.example.org", **overrides: Any) -> Config:
    (tmp_path / "logs").mkdir(exist_ok=True)
    return parse_config(config_data(tmp_path, url, **overrides), {ENV_API_KEY: FAKE_KEY})


def write_toml(path: Path, tmp_path: Path, url: str, extra: str = "") -> None:
    """A real configuration file for CLI and subprocess tests (no key in it, by design)."""
    (tmp_path / "logs").mkdir(exist_ok=True)
    path.write_text(
        f"""
[server]
url = "{url}"
timeout_seconds = 5

[collector]
state_dir = "{tmp_path / "state"}"
host_ip = "{HOST_IP}"

[options]
flush_interval_seconds = 0.1
batch_size = 10

[retry]
max_attempts = 3
base_delay_seconds = 0.05
max_delay_seconds = 1
jitter = 0

[[sources]]
path = "{tmp_path / "logs" / "auth.log"}"
timestamp_timezone = "UTC"
{extra}
"""
    )
