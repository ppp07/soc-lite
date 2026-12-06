"""Deterministic delivery test doubles: a scriptable fake server and a manual clock.

``FakeServer`` is a ``Transport``: it records every request, stores events with the backend's
(api key, fingerprint) de-duplication, and answers like the real endpoint unless a scripted
action says otherwise. No sockets, no sleeping, no real credentials.
"""

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import Any

from soc_collector.config import RetryConfig, ServerConfig
from soc_collector.mapping import EventMapper, MapperSettings
from soc_collector.metrics import Metrics
from soc_collector.parsers import LineParser
from soc_collector.parsers.protocol import LineParserProtocol
from soc_collector.pipeline import Pipeline, PipelineState, Source
from soc_collector.secrets import Secret
from soc_collector.sender import EventSender, HttpResponse, Transport, TransportError
from soc_collector.status import StatusWriter
from tests.conftest import FAKE_KEY
from tests.rig import Rig

LINE = "2026-12-03T19:{minute:02d}:{second:02d}+00:00 host sshd[5]: Failed password for {user} from {ip} port 22 ssh2"
HOST_IP = "198.51.100.7"


def log_line(n: int, user: str = "root", ip: str = "192.0.2.1") -> str:
    return LINE.format(minute=(n // 60) % 60, second=n % 60, user=user, ip=ip)


def server_config(url: str = "https://soc.example.org", api_key: str = FAKE_KEY) -> ServerConfig:
    return ServerConfig(url, Secret(api_key), allow_insecure_http=False, timeout_seconds=5.0)


def reply(status: int, payload: Any = None, **headers: str) -> HttpResponse:
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return HttpResponse(status, {k.lower().replace("_", "-"): v for k, v in headers.items()}, body)


def result_body(
    accepted: int = 0, duplicates: int = 0, rejected: int = 0, failed: int = 0
) -> dict[str, Any]:
    return {
        "accepted": accepted,
        "duplicates": duplicates,
        "rejected": rejected,
        "failed": failed,
        "errors": [],
        "errors_truncated": False,
    }


@dataclass
class Request:
    headers: Mapping[str, str]
    events: list[dict[str, Any]]


type Action = (
    HttpResponse | Exception | Callable[["FakeServer", list[dict[str, Any]]], HttpResponse]
)


class FakeServer:
    def __init__(self) -> None:
        self.script: list[Action] = []
        self.requests: list[Request] = []
        self.stored: dict[str, dict[str, Any]] = {}

    def store(self, events: list[dict[str, Any]]) -> tuple[int, int]:
        accepted = duplicates = 0
        for event in events:
            if event["fingerprint"] in self.stored:
                duplicates += 1
            else:
                self.stored[event["fingerprint"]] = event
                accepted += 1
        return accepted, duplicates

    def post(
        self, url: str, headers: Mapping[str, str], body: bytes, timeout: float
    ) -> HttpResponse:
        assert url.endswith("/api/v1/ingest/events")
        events = json.loads(body)["events"]
        self.requests.append(Request(dict(headers), events))
        if self.script:
            action = self.script.pop(0)
            if isinstance(action, Exception):
                raise action
            if callable(action):
                return action(self, events)
            return action
        accepted, duplicates = self.store(events)
        return reply(201, result_body(accepted, duplicates))


def accept_then_lose(kind_error: TransportError) -> Action:
    """The server stores the batch but the answer never reaches the collector."""

    def action(server: FakeServer, events: list[dict[str, Any]]) -> HttpResponse:
        server.store(events)
        raise kind_error

    return action


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class SimulatedCrash(BaseException):
    """Stands in for the process dying: not an Exception, so nothing in the code catches it."""


class Harness:
    """A rig, a fake server and a pipeline that can be restarted like a process."""

    def __init__(
        self,
        root: Path,
        *,
        batch_size: int = 100,
        retry: RetryConfig | None = None,
        host_ip: str | None = HOST_IP,
        with_status: bool = True,
        api_key: str = FAKE_KEY,
        transport: Transport | None = None,
        parser: LineParserProtocol | None = None,
        mapper_overrides: dict[str, Any] | None = None,
        **tailer_options: Any,
    ) -> None:
        tailer_options.setdefault("max_lines", 1000)
        self.rig = Rig(root, from_start=True, **tailer_options)
        self.server = FakeServer()
        self.clock = Clock()
        self.retry = retry or RetryConfig(
            max_attempts=3, base_delay_seconds=1, max_delay_seconds=8, jitter=0
        )
        self.batch_size = batch_size
        self.host_ip = host_ip
        self.status_dir = self.rig.state_dir
        self.with_status = with_status
        self.parser: LineParserProtocol = parser or LineParser(UTC)
        self.mapper_overrides = mapper_overrides or {}
        self.api_key = api_key
        self.transport: Transport = transport or self.server
        self.metrics: Metrics
        self.pipeline: Pipeline
        self.build()

    def build(self) -> None:
        self.metrics = Metrics()
        mapper = EventMapper(
            MapperSettings(
                host_id=self.rig.store.host_id, host_ip=self.host_ip, **self.mapper_overrides
            )
        )
        sender = EventSender(
            server_config(api_key=self.api_key), transport=self.transport, max_retry_after=300.0
        )
        status = StatusWriter(self.status_dir, monotonic=self.clock) if self.with_status else None
        self.pipeline = Pipeline(
            [Source(self.rig.tailer, self.parser)],
            mapper,
            sender,
            self.metrics,
            self.retry,
            batch_size=self.batch_size,
            status=status,
            clock=self.clock,
            rng=lambda: 1.0,
        )

    def restart(self) -> None:
        self.rig.restart()
        self.build()

    def checkpoint_offset(self) -> int:
        state = self.rig.store.get(self.rig.key)
        return state.offset if state else 0

    def line_end(self, count: int, lines: list[str]) -> int:
        return sum(len(line.encode()) + 1 for line in lines[:count])

    def run_until_idle(self, *, max_steps: int = 50) -> None:
        for _ in range(max_steps):
            report = self.pipeline.step()
            if not report.busy:
                return
        msg = "pipeline kept working"
        raise AssertionError(msg)

    def settle(self, *, max_steps: int = 500) -> None:
        """Step, advancing the fake clock through any backoff, until nothing is left to do."""
        for _ in range(max_steps):
            report = self.pipeline.step()
            if self.pipeline.state is PipelineState.HALTED:
                return
            if not report.busy and self.pipeline.pending_events == 0 and report.wait_seconds == 0:
                return
            self.clock.advance(report.wait_seconds)
        msg = "pipeline did not settle"
        raise AssertionError(msg)
