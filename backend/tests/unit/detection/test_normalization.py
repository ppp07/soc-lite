from datetime import datetime, timedelta, timezone

import pytest

from app.modules.detection.normalization import (
    IpScope,
    Vocabulary,
    classify_ip,
    normalize_event,
    normalize_events,
)
from app.modules.events.schemas import Category, Outcome
from tests.unit.detection.helpers import T0, doc


def test_normalizes_a_valid_event() -> None:
    event = normalize_event(doc(5, action="LOGIN", user=" Alice\n", ip="203.0.113.9"))
    assert event is not None
    assert event.action == "login"
    assert event.username == "alice"
    assert event.source_scope is IpScope.OTHER  # documentation range: no claim of "public"
    assert event.is_failed_auth
    assert not event.is_successful_auth
    assert not event.is_denied
    assert event.timestamp == T0 + timedelta(seconds=5)


@pytest.mark.parametrize(
    ("ip", "scope"),
    [
        ("127.0.0.1", IpScope.LOOPBACK),
        ("::1", IpScope.LOOPBACK),
        ("10.1.2.3", IpScope.PRIVATE),
        ("172.16.0.1", IpScope.PRIVATE),
        ("192.168.1.1", IpScope.PRIVATE),
        ("fd00::1", IpScope.PRIVATE),
        ("169.254.1.1", IpScope.LINK_LOCAL),
        ("224.0.0.1", IpScope.MULTICAST),
        ("8.8.8.8", IpScope.GLOBAL),
        ("100.64.0.1", IpScope.OTHER),
    ],
)
def test_ip_scope(ip: str, scope: IpScope) -> None:
    assert classify_ip(ip) is scope


def test_ip_scope_invalid() -> None:
    assert classify_ip("not-an-ip") is None


def test_naive_timestamp_is_treated_as_utc_and_offsets_converted() -> None:
    naive = normalize_event(doc(datetime(2026, 1, 1, 0, 0)))
    assert naive is not None
    assert naive.timestamp.utcoffset() == timedelta(0)
    plus2 = datetime(2026, 1, 1, 2, 0, tzinfo=timezone(timedelta(hours=2)))
    shifted = normalize_event(doc(plus2))
    assert shifted is not None
    assert shifted.timestamp.hour == 0


@pytest.mark.parametrize(
    "mutation",
    [
        {"timestamp": "2026-01-01"},
        {"timestamp": None},
        {"category": "bogus"},
        {"category": None},
        {"severity": "urgent"},
        {"outcome": "maybe"},
        {"action": ""},
        {"action": 5},
        {"source_ip": "999.1.1.1"},
        {"source_ip": None},
        {"source_app": None},
        {"_id": None},
    ],
)
def test_malformed_events_are_skipped_not_raised(mutation: dict[str, object]) -> None:
    assert normalize_event({**doc(), **mutation}) is None


@pytest.mark.parametrize("missing", ["timestamp", "category", "severity", "source_ip", "action"])
def test_incomplete_events_are_skipped(missing: str) -> None:
    broken = doc()
    del broken[missing]
    assert normalize_event(broken) is None


def test_missing_outcome_defaults_to_unknown() -> None:
    d = doc()
    del d["outcome"]
    event = normalize_event(d)
    assert event is not None
    assert event.outcome is Outcome.UNKNOWN
    assert not event.is_failed_auth


def test_bad_optional_fields_are_dropped_not_fatal() -> None:
    d = doc(user=None)
    d["destination_ip"] = "nope"
    d["metadata"] = {"username": 12, "status_code": True}
    event = normalize_event(d)
    assert event is not None
    assert event.destination_ip is None
    assert event.username is None
    assert event.http_status is None
    d["metadata"] = "not-a-dict"
    assert normalize_event(d) is not None
    d["metadata"] = {"username": "x" * 500, "status_code": 99999}
    event = normalize_event(d)
    assert event is not None
    assert event.username is not None
    assert len(event.username) == 64
    assert event.http_status is None


def test_logout_is_not_a_successful_login() -> None:
    event = normalize_event(doc(outcome="success", action="user.logout"))
    assert event is not None
    assert not event.is_successful_auth
    login = normalize_event(doc(outcome="success", action="user.login"))
    assert login is not None
    assert login.is_successful_auth


def test_denied_detection_by_status_or_action_and_not_for_auth_failures() -> None:
    by_status = normalize_event(doc(category="web", action="get", status=403))
    by_action = normalize_event(doc(category="file", action="access.denied"))
    login_fail = normalize_event(doc(category="authentication", status=401))
    ok_but_403 = normalize_event(doc(category="web", outcome="success", status=403))
    assert by_status
    assert by_status.is_denied
    assert by_action
    assert by_action.is_denied
    assert login_fail
    assert not login_fail.is_denied
    assert ok_but_403
    assert not ok_but_403.is_denied


def test_custom_vocabulary() -> None:
    vocab = Vocabulary(denied_markers=("refused",), denied_http_statuses=frozenset())
    event = normalize_event(doc(category="network", action="conn.refused"), vocab)
    assert event
    assert event.is_denied
    other = normalize_event(doc(category="web", status=403), vocab)
    assert other
    assert not other.is_denied


def test_normalize_events_sorts_and_counts_skipped() -> None:
    events, skipped = normalize_events([doc(10), {"junk": 1}, doc(1)])
    assert skipped == 1
    assert [e.timestamp for e in events] == sorted(e.timestamp for e in events)
    assert events[0].category is Category.AUTHENTICATION
