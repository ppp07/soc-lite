from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from bson import ObjectId
from pydantic import ValidationError

from app.common.pagination import decode_cursor, encode_cursor
from app.core.errors import ValidationFailedError
from app.modules.events.schemas import EventIn, Severity, strip_control_chars


def valid(**overrides: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "timestamp": "2026-11-01T10:00:00Z",
        "category": "network",
        "action": "Connection_Denied",
        "severity": "high",
        "description": "Blocked inbound connection",
        "source_ip": "203.0.113.7",
        "source_app": "Firewall-1",
    }
    event.update(overrides)
    return event


def test_valid_event_is_normalized() -> None:
    event = EventIn.model_validate(
        valid(timestamp="2026-11-01T12:00:00+02:00", source_ip="2001:0db8:0:0:0:0:0:1")
    )
    assert event.timestamp == datetime(2026, 11, 1, 10, 0, tzinfo=UTC)
    assert event.timestamp.utcoffset() == timedelta(0)
    assert event.source_ip == "2001:db8::1"  # canonical IPv6
    assert event.action == "connection_denied"
    assert event.source_app == "firewall-1"
    assert event.outcome.value == "unknown"
    assert event.destination_ip is None
    assert event.metadata == {}


@pytest.mark.parametrize(
    "overrides",
    [
        {"timestamp": "2026-11-01T10:00:00"},  # naive
        {"timestamp": "2999-01-01T00:00:00Z"},  # future
        {"timestamp": "9999-12-31T23:00:00-05:00"},  # offset overflows datetime range
        {"timestamp": "0001-01-01T00:00:00+01:00"},  # underflow
        {"timestamp": "1999-12-31T23:59:59Z"},  # before the accepted floor
        {"metadata": {"bad\nkey": 1}},  # control character in a key
        {"timestamp": "yesterday"},
        {"source_ip": "999.1.1.1"},
        {"source_ip": "203.0.113.7/24"},
        {"source_ip": "example.com"},
        {"destination_ip": "not-an-ip"},
        {"category": "weather"},
        {"severity": "apocalyptic"},
        {"outcome": "maybe"},
        {"action": "rm -rf /"},
        {"action": ""},
        {"source_app": "Has Space"},
        {"description": ""},
        {"description": "   \n\t "},
        {"description": "x" * 1001},
        {"raw": "x" * 8193},
        {"fingerprint": "has spaces"},
        {"unknown_field": 1},
        {"metadata": {"$ne": 1}},
        {"metadata": {"a.b": 1}},
        {"metadata": {"a": {"$where": "1"}}},
        {"metadata": {"a": {"b": {"c": {"d": 1}}}}},
        {"metadata": {f"k{i}": i for i in range(51)}},
        {"metadata": {"k": "x" * 1025}},
        {"metadata": {"k": float("inf")}},
        {"metadata": {"k": 2**70}},
        {"metadata": {"k": object()}},
    ],
)
def test_invalid_events_rejected(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        EventIn.model_validate(valid(**overrides))


def test_description_control_characters_are_neutralized() -> None:
    event = EventIn.model_validate(valid(description="line1\nFAKE 2026 [ERROR]\x1b[31m red\x00"))
    assert "\n" not in event.description
    assert "\x1b" not in event.description
    assert "\x00" not in event.description
    assert strip_control_chars("a‮b") == "a b"  # bidi override replaced


def test_raw_keeps_newlines_but_drops_control_chars() -> None:
    event = EventIn.model_validate(valid(raw="a\nb\x00c\x1b"))
    assert event.raw == "a\nbc"


def test_nested_metadata_within_limits_accepted() -> None:
    meta = {"geo": {"country": "NL", "tags": ["a", "b"]}, "ok": True, "n": 1.5, "none": None}
    assert EventIn.model_validate(valid(metadata=meta)).metadata == meta


def test_severity_ranks_are_ordered() -> None:
    ranks = [s.rank for s in Severity]
    assert ranks == sorted(ranks)
    assert Severity.CRITICAL.rank > Severity.INFO.rank


def test_cursor_round_trip() -> None:
    ts = datetime(2026, 11, 1, 10, 0, 0, 123000, tzinfo=UTC)
    oid = ObjectId()
    cursor = encode_cursor(ts, oid, ascending=False)
    assert decode_cursor(cursor, ascending=False) == (ts, oid)


@pytest.mark.parametrize(
    "cursor", ["", "!!!", "e30", "bm90LWpzb24", "eyJ0IjoiYSIsImkiOiJ4IiwiYSI6dHJ1ZX0", "a" * 300]
)
def test_malformed_cursors_rejected(cursor: str) -> None:
    with pytest.raises(ValidationFailedError):
        decode_cursor(cursor, ascending=True)


def test_cursor_bound_to_sort_direction() -> None:
    cursor = encode_cursor(datetime.now(UTC), ObjectId(), ascending=True)
    with pytest.raises(ValidationFailedError):
        decode_cursor(cursor, ascending=False)


def test_metadata_string_values_are_neutralized() -> None:
    event = EventIn.model_validate(
        valid(metadata={"user": "bob\n[ALERT] fake\x1b[31m", "n": ["a\x00b"]})
    )
    assert event.metadata == {"user": "bob [ALERT] fake [31m", "n": ["a b"]}
