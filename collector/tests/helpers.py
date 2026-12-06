"""Shared helpers for the mapping unit tests and the backend contract tests."""

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from soc_collector.mapping import (
    DropReason,
    EventMapper,
    LineOrigin,
    Mapped,
    MapperSettings,
)
from soc_collector.parsers import (
    AuthRecord,
    LineParser,
    Parsed,
    ParserOptions,
    RecordKind,
    WebAccessRecord,
    WebErrorRecord,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"
NOW = datetime(2026, 12, 3, 20, 0, 0, tzinfo=UTC)
HOST_ID = "0123456789abcdef0123456789abcdef"
GEN_A = "a" * 32
GEN_B = "b" * 32
HOST_IP = "198.51.100.7"
EVENT_FIELDS = {
    "timestamp", "category", "action", "outcome", "severity", "description",
    "source_ip", "destination_ip", "source_app", "metadata", "raw", "fingerprint",
}  # fmt: skip
CATEGORIES = {"authentication", "network", "web", "process", "file", "system", "other"}
SEVERITIES = {"info", "low", "medium", "high", "critical"}
OUTCOMES = {"success", "failure", "unknown"}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")  # backend AppName / ActionName


def settings(**overrides: Any) -> MapperSettings:
    base: dict[str, Any] = {"host_id": HOST_ID, "host_ip": HOST_IP}
    base.update(overrides)
    return MapperSettings(**base)


def origin(offset: int = 0, generation: str = GEN_A) -> LineOrigin:
    return LineOrigin(generation, offset)


def map_fixture(
    name: str, mapper: EventMapper, *, parser_options: ParserOptions | None = None
) -> tuple[list[dict[str, Any]], list[DropReason]]:
    parser = LineParser(ZoneInfo("Europe/Berlin"), parser_options, clock=lambda: NOW)
    events: list[dict[str, Any]] = []
    drops: list[DropReason] = []
    offset = 0
    for line in (FIXTURES / name).read_text().splitlines():
        result = parser.parse(line)
        if isinstance(result, Parsed):
            mapped = mapper.map(result.record, line=line, origin=origin(offset))
            if isinstance(mapped, Mapped):
                events.append(mapped.event)
            else:
                drops.append(mapped.reason)
        offset += len(line.encode()) + 1
    return events, drops


def rec(kind: RecordKind, **fields: Any) -> AuthRecord:
    base: dict[str, Any] = {
        "kind": kind,
        "timestamp": datetime(2026, 12, 3, 18, 39, tzinfo=UTC),
        "hostname": "lab-host",
        "program": "sshd",
        "pid": 7,
    }
    base.update(fields)
    return AuthRecord(**base)


def map_one(
    record: AuthRecord, mapper: EventMapper | None = None, line: str = "x"
) -> dict[str, Any]:
    result = (mapper or EventMapper(settings())).map(record, line=line, origin=origin())
    assert isinstance(result, Mapped), result
    return result.event


def web_access(**fields: Any) -> WebAccessRecord:
    base: dict[str, Any] = {
        "timestamp": datetime(2026, 12, 3, 18, 39, tzinfo=UTC),
        "remote_ip": "203.0.113.9",
        "status": 404,
        "method": "GET",
        "path": "/missing",
    }
    base.update(fields)
    return WebAccessRecord(**base)


def web_error(**fields: Any) -> WebErrorRecord:
    base: dict[str, Any] = {
        "timestamp": datetime(2026, 12, 3, 18, 39, tzinfo=UTC),
        "level": "error",
        "pid": 12,
        "tid": 13,
        "message": "open() failed",
    }
    base.update(fields)
    return WebErrorRecord(**base)
