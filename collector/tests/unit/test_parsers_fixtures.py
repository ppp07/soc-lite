"""Parsers against authentic output captured from disposable Linux containers."""

from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from soc_collector.parsers import (
    AuthRecord,
    Failed,
    Ignored,
    LineParser,
    Parsed,
    ParseResult,
    ParserOptions,
    RecordKind,
    Suppressed,
    SuppressReason,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
BERLIN = ZoneInfo("Europe/Berlin")
NOW = datetime(2026, 12, 3, 20, 0, 0, tzinfo=UTC)  # shortly after the capture


def lines(name: str) -> list[str]:
    return (FIXTURES / name).read_text().splitlines()


def run(name: str, *, options: ParserOptions | None = None) -> list[tuple[str, ParseResult]]:
    parser = LineParser(BERLIN, options, clock=lambda: NOW)
    return [(line, parser.parse(line)) for line in lines(name)]


def records(results: list[tuple[str, ParseResult]]) -> list[AuthRecord]:
    return [r.record for _, r in results if isinstance(r, Parsed)]


def of_kind(recs: list[AuthRecord], kind: RecordKind) -> list[AuthRecord]:
    return [r for r in recs if r.kind is kind]


@pytest.fixture(params=["auth_iso.log", "auth_legacy.log"])
def captured(request: pytest.FixtureRequest) -> list[tuple[str, ParseResult]]:
    return run(request.param)


def test_no_authentic_line_fails_to_parse(captured: list[tuple[str, ParseResult]]) -> None:
    assert [line for line, r in captured if isinstance(r, Failed)] == []


def test_kinds_and_counts_on_the_captured_scenario(
    captured: list[tuple[str, ParseResult]],
) -> None:
    kinds = Counter(r.kind for r in records(captured))
    assert kinds == {
        RecordKind.SSH_ACCEPTED: 3,
        RecordKind.SSH_FAILED: 8,
        RecordKind.SSH_INVALID_USER: 3,
        RecordKind.SSH_PREAUTH_CLOSE: 9,
        RecordKind.SUDO_COMMAND: 2,
        RecordKind.SUDO_FAILURE: 2,
        RecordKind.SU_FAILURE: 2,
    }


def test_successful_ssh_logins(captured: list[tuple[str, ParseResult]]) -> None:
    accepted = of_kind(records(captured), RecordKind.SSH_ACCEPTED)
    assert [(r.username, r.auth_method, r.remote_ip) for r in accepted] == [
        ("alice", "password", "192.0.2.10"),
        ("alice", "publickey", "192.0.2.10"),
        ("bob", "password", "2001:db8::4"),
    ]
    assert all(r.port and not r.invalid_user for r in accepted)
    assert all(r.program == "sshd" and r.hostname == "lab-host" for r in accepted)


def test_failed_ssh_logins_and_invalid_users(captured: list[tuple[str, ParseResult]]) -> None:
    failed = of_kind(records(captured), RecordKind.SSH_FAILED)
    valid = [r for r in failed if not r.invalid_user]
    invalid = [r for r in failed if r.invalid_user]
    assert [r.username for r in valid] == ["alice", "alice", "alice", "bob", "root"]
    assert {r.username for r in invalid} == {
        "admin",
        "nosuchuser",
        "root from 203.0.113.9 port 1 ssh2",
    }
    precursor = of_kind(records(captured), RecordKind.SSH_INVALID_USER)
    assert all(r.invalid_user for r in precursor)
    assert {r.username for r in precursor} == {r.username for r in invalid}


def test_forged_username_cannot_move_the_source_ip(
    captured: list[tuple[str, ParseResult]],
) -> None:
    """A real attempt with a username built to look like ``from 203.0.113.9 port 1``."""
    forged = [r for r in records(captured) if r.username and "203.0.113.9" in r.username]
    assert len(forged) == 3  # Invalid user, Failed password, Connection closed
    assert {r.remote_ip for r in forged} == {"192.0.2.10"}  # the true client, never 203.0.113.9
    assert all(r.suspicious_syntax for r in forged)
    assert not any(r.suspicious_syntax for r in records(captured) if r not in forged)
    assert all(r.remote_ip != "203.0.113.9" for r in records(captured))


def test_pam_sshd_duplicates_are_suppressed_so_failures_are_not_double_counted(
    captured: list[tuple[str, ParseResult]],
) -> None:
    pam_sshd = [
        line for line, _ in captured if "pam_unix(sshd:auth): authentication failure" in line
    ]
    failed_password = [line for line, _ in captured if "Failed password for" in line]
    assert len(pam_sshd) == len(failed_password) == 8
    suppressed = Counter(r.reason for _, r in captured if isinstance(r, Suppressed))
    assert suppressed[SuppressReason.PAM_SSHD_DUPLICATE] == 8
    assert suppressed[SuppressReason.PAM_SUDO_DUPLICATE] == 1
    # One event per real failed attempt, not two.
    assert len(of_kind(records(captured), RecordKind.SSH_FAILED)) == len(failed_password)
    assert not of_kind(records(captured), RecordKind.PAM_AUTH_FAILURE)


def test_pam_chatter_and_sessions_are_ignored_not_failed(
    captured: list[tuple[str, ParseResult]],
) -> None:
    for line, result in captured:
        if "session opened" in line or "session closed" in line or "check pass" in line:
            assert isinstance(result, Ignored)
        if "Server listening" in line:
            assert isinstance(result, Ignored)


def test_sudo_keeps_only_the_executable_by_default(
    captured: list[tuple[str, ParseResult]],
) -> None:
    sudo = of_kind(records(captured), RecordKind.SUDO_COMMAND)
    assert [(r.username, r.target_user, r.command) for r in sudo] == [
        ("alice", "root", "/usr/bin/ls"),
        ("alice", "bob", "/usr/bin/id"),
    ]
    assert not any("/root" in (r.command or "") for r in records(captured))
    assert all(r.remote_ip is None for r in sudo)  # local events carry no remote address


def test_sudo_arguments_only_when_explicitly_enabled() -> None:
    results = run("auth_iso.log", options=ParserOptions(sudo_log_args=True))
    commands = [r.command for r in of_kind(records(results), RecordKind.SUDO_COMMAND)]
    assert commands == ["/usr/bin/ls /root", "/usr/bin/id"]


def test_sudo_failures_and_su(captured: list[tuple[str, ParseResult]]) -> None:
    failures = of_kind(records(captured), RecordKind.SUDO_FAILURE)
    assert [(r.username, r.failure_reason, r.attempts) for r in failures] == [
        ("alice", "incorrect_password", 1),
        ("bob", "not_in_sudoers", None),
    ]
    su = of_kind(records(captured), RecordKind.SU_FAILURE)
    assert [(r.username, r.target_user, r.tty) for r in su] == [("bob", "alice", "pts/0")] * 2


def test_iso_and_legacy_captures_agree_event_for_event() -> None:
    iso = records(run("auth_iso.log"))
    legacy = records(run("auth_legacy.log"))
    assert [r.kind for r in iso] == [r.kind for r in legacy]
    assert [(r.username, r.remote_ip) for r in iso] == [(r.username, r.remote_ip) for r in legacy]
    # Same wall clock minute: Berlin local time was converted with the configured zone.
    assert {r.timestamp.replace(second=0, microsecond=0).hour for r in legacy} == {18}
    assert all(r.timestamp.tzinfo is UTC for r in iso + legacy)
    assert all(r.timestamp.date().isoformat() == "2026-12-03" for r in iso + legacy)


def test_legacy_capture_requires_the_right_zone() -> None:
    """The same lines read as UTC land an hour later: the timezone setting matters."""
    as_utc = LineParser(UTC, clock=lambda: NOW)
    berlin = LineParser(BERLIN, clock=lambda: NOW)
    line = next(line for line in lines("auth_legacy.log") if "Accepted password" in line)
    a, b = as_utc.parse(line), berlin.parse(line)
    assert isinstance(a, Parsed)
    assert isinstance(b, Parsed)
    assert a.record.timestamp - b.record.timestamp == datetime(2026, 1, 1, 1) - datetime(2026, 1, 1)


def test_extra_capture_su_success_sudo_tty_max_auth() -> None:
    recs = records(run("auth_extra.log"))
    su = of_kind(recs, RecordKind.SU_SUCCESS)
    assert [(r.username, r.target_user, r.tty) for r in su] == [("bob", "alice", "pts/0")]
    sudo = of_kind(recs, RecordKind.SUDO_COMMAND)
    assert [(r.tty, r.command) for r in sudo] == [("pts/0", "/usr/bin/ls")]
    failure = of_kind(recs, RecordKind.SUDO_FAILURE)
    assert [(r.failure_reason, r.attempts, r.tty) for r in failure] == [
        ("incorrect_password", 3, "pts/0")
    ]
    maximum = of_kind(recs, RecordKind.SSH_MAX_AUTH)
    assert [(r.username, r.remote_ip) for r in maximum] == [("alice", "192.0.2.10")]


def test_every_record_is_utc_and_carries_no_raw_text(
    captured: list[tuple[str, ParseResult]],
) -> None:
    for r in records(captured):
        assert r.timestamp.utcoffset() is not None
        assert not any(isinstance(v, str) and "\n" in v for v in vars_of(r).values())


def vars_of(record: AuthRecord) -> dict[str, object]:
    return {name: getattr(record, name) for name in record.__slots__}


def test_helper_types_for_mypy() -> None:
    probe: Callable[[str], list[str]] = lines
    assert probe("auth_extra.log")
