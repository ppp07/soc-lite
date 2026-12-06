import json
import re
from collections import Counter
from datetime import UTC, datetime
from typing import Any

import pytest

from soc_collector.mapping import (
    SOURCE_APPS,
    Dropped,
    DropReason,
    EventMapper,
    LineOrigin,
    Mapped,
    MapperSettings,
    fingerprint,
    is_valid_fingerprint,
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
from tests.helpers import (
    CATEGORIES,
    EVENT_FIELDS,
    GEN_A,
    GEN_B,
    HOST_ID,
    HOST_IP,
    NAME_RE,
    NOW,
    OUTCOMES,
    SEVERITIES,
    map_fixture,
    map_one,
    origin,
    rec,
    settings,
    web_access,
    web_error,
)

# --- the authentic captures map to well-formed events ----------------------------------------


@pytest.fixture(params=["auth_iso.log", "auth_legacy.log", "auth_extra.log"])
def mapped_fixture(request: pytest.FixtureRequest) -> list[dict[str, Any]]:
    return map_fixture(request.param, EventMapper(settings()))[0]


def test_every_event_has_exactly_the_event_in_fields_and_valid_enums(
    mapped_fixture: list[dict[str, Any]],
) -> None:
    assert mapped_fixture
    for event in mapped_fixture:
        assert set(event) <= EVENT_FIELDS
        assert {"timestamp", "category", "action", "severity", "description", "source_ip",
                "source_app", "fingerprint"} <= set(event)  # fmt: skip
        assert event["category"] in CATEGORIES
        assert event["severity"] in SEVERITIES
        assert event["outcome"] in OUTCOMES
        assert event["source_app"] in SOURCE_APPS
        assert NAME_RE.fullmatch(event["action"])
        assert NAME_RE.fullmatch(event["source_app"])
        assert 1 <= len(event["description"]) <= 1000
        assert "raw" not in event  # include_raw is off by default
        json.dumps(event)  # plain JSON types only


def test_timestamps_are_timezone_aware_utc_strings(mapped_fixture: list[dict[str, Any]]) -> None:
    for event in mapped_fixture:
        parsed = datetime.fromisoformat(event["timestamp"])
        assert parsed.utcoffset() is not None
        assert parsed.utcoffset().total_seconds() == 0  # type: ignore[union-attr]
        assert parsed <= NOW


def test_metadata_is_flat_bounded_and_uses_safe_keys(mapped_fixture: list[dict[str, Any]]) -> None:
    for event in mapped_fixture:
        meta = event["metadata"]
        assert len(meta) <= 50
        for key, value in meta.items():
            assert re.fullmatch(r"[a-z_]{1,64}", key)  # no '$', no '.', no control characters
            assert isinstance(value, str | int | bool)
            if isinstance(value, str):
                assert len(value) <= 1024
        assert meta["host"] == "lab-host"
        assert "program" in meta


def test_fixture_event_counts_and_preauth_close_is_dropped_by_default() -> None:
    events, drops = map_fixture("auth_iso.log", EventMapper(settings()))
    assert Counter(drops) == {DropReason.PREAUTH_CLOSE_DISABLED: 9}
    assert Counter((e["category"], e["action"], e["outcome"]) for e in events) == {
        ("authentication", "ssh_login", "success"): 3,
        ("authentication", "ssh_login", "failure"): 8,
        ("authentication", "ssh_invalid_user", "unknown"): 3,
        ("process", "sudo_command", "success"): 2,
        ("process", "sudo_failure", "failure"): 2,
        ("process", "su", "failure"): 2,
    }
    assert not any(e["action"] == "ssh_connection_closed" for e in events)


def test_preauth_close_can_be_enabled_explicitly() -> None:
    events, drops = map_fixture("auth_iso.log", EventMapper(settings(emit_preauth_close=True)))
    assert drops == []
    closes = [e for e in events if e["action"] == "ssh_connection_closed"]
    assert len(closes) == 9
    assert {(e["category"], e["outcome"], e["severity"]) for e in closes} == {
        ("authentication", "unknown", "info")
    }


# --- classification: local vs remote ---------------------------------------------------------


def test_remote_events_use_the_real_remote_ip_and_local_events_use_the_configured_host_ip() -> None:
    events, _ = map_fixture("auth_iso.log", EventMapper(settings()))
    for event in events:
        if event["category"] == "authentication":
            assert event["source_ip"] in {
                "192.0.2.10",
                "2001:db8::4",
            }  # never the forged 203.0.113.9
            assert event["destination_ip"] == HOST_IP
            assert "source_ip_is_host" not in event["metadata"]
        else:
            assert event["category"] == "process"
            assert event["source_ip"] == HOST_IP
            assert "destination_ip" not in event
            assert event["metadata"]["source_ip_is_host"] is True


def test_forged_username_event_keeps_the_true_ip_and_is_flagged() -> None:
    events, _ = map_fixture("auth_iso.log", EventMapper(settings()))
    forged = [e for e in events if "203.0.113.9" in e["metadata"].get("username", "")]
    assert len(forged) == 2 + 0  # Invalid user + Failed password (the close event is dropped)
    for event in forged:
        assert event["source_ip"] == "192.0.2.10"
        assert event["metadata"]["suspicious_syntax"] is True


def test_local_events_without_host_ip_are_dropped_and_never_get_an_invented_address() -> None:
    mapper = EventMapper(settings(host_ip=None))
    events, drops = map_fixture("auth_iso.log", mapper)
    assert Counter(drops)[DropReason.UNPUBLISHABLE_NO_HOST_IP] == 6  # 2 sudo + 2 sudo fail + 2 su
    assert not any(e["category"] == "process" for e in events)
    assert all("destination_ip" not in e for e in events)  # not invented either
    assert not any(e["source_ip"] in {"127.0.0.1", "::1", "0.0.0.0"} for e in events)  # noqa: S104
    assert any(e["category"] == "authentication" for e in events)  # remote events still flow


def test_pam_failure_remote_is_authentication_and_local_is_process() -> None:
    remote = map_one(
        rec(RecordKind.PAM_AUTH_FAILURE, program="vsftpd", username="bob",
            remote_ip="198.51.100.4", pam_service="vsftpd")
    )  # fmt: skip
    assert (remote["category"], remote["source_ip"], remote["source_app"]) == (
        "authentication", "198.51.100.4", "pam",
    )  # fmt: skip
    assert (remote["action"], remote["outcome"]) == ("pam_auth_failure", "failure")
    local = map_one(
        rec(RecordKind.PAM_AUTH_FAILURE, program="login", username="alice", pam_service="login")
    )
    assert (local["category"], local["source_ip"]) == ("process", HOST_IP)
    assert local["metadata"]["source_ip_is_host"] is True
    assert local["metadata"]["pam_service"] == "login"


# --- the mapping table -----------------------------------------------------------------------

ROOT = {"username": "root", "remote_ip": "192.0.2.1", "port": 22, "auth_method": "password"}
USER = {"username": "alice", "remote_ip": "192.0.2.1", "port": 22, "auth_method": "password"}


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        (rec(RecordKind.SSH_ACCEPTED, **USER), ("authentication", "ssh_login", "success", "info", "sshd")),
        (rec(RecordKind.SSH_ACCEPTED, **ROOT), ("authentication", "ssh_login", "success", "medium", "sshd")),
        (rec(RecordKind.SSH_FAILED, **USER), ("authentication", "ssh_login", "failure", "low", "sshd")),
        (rec(RecordKind.SSH_FAILED, invalid_user=True, **USER), ("authentication", "ssh_login", "failure", "low", "sshd")),
        (rec(RecordKind.SSH_INVALID_USER, invalid_user=True, **USER), ("authentication", "ssh_invalid_user", "unknown", "info", "sshd")),
        (rec(RecordKind.SSH_MAX_AUTH, **USER), ("authentication", "ssh_max_auth_attempts", "unknown", "low", "sshd")),
        (rec(RecordKind.SUDO_COMMAND, program="sudo", username="alice", target_user="root", command="/bin/ls"), ("process", "sudo_command", "success", "info", "sudo")),
        (rec(RecordKind.SUDO_FAILURE, program="sudo", username="a", target_user="root", command="/bin/ls", failure_reason="incorrect_password", attempts=3), ("process", "sudo_failure", "failure", "low", "sudo")),
        (rec(RecordKind.SUDO_FAILURE, program="sudo", username="a", target_user="root", command="/bin/ls", failure_reason="password_required"), ("process", "sudo_failure", "failure", "low", "sudo")),
        (rec(RecordKind.SUDO_FAILURE, program="sudo", username="a", target_user="root", command="/bin/ls", failure_reason="not_in_sudoers"), ("process", "sudo_failure", "failure", "medium", "sudo")),
        (rec(RecordKind.SUDO_FAILURE, program="sudo", username="a", target_user="root", command="/bin/ls", failure_reason="command_not_allowed"), ("process", "sudo_failure", "failure", "medium", "sudo")),
        (rec(RecordKind.SU_SUCCESS, program="su", username="bob", target_user="alice"), ("process", "su", "success", "info", "su")),
        (rec(RecordKind.SU_SUCCESS, program="su", username="bob", target_user="root"), ("process", "su", "success", "low", "su")),
        (rec(RecordKind.SU_FAILURE, program="su", username="bob", target_user="alice"), ("process", "su", "failure", "low", "su")),
        (rec(RecordKind.SU_FAILURE, program="su", username="bob", target_user="root"), ("process", "su", "failure", "medium", "su")),
    ],
)  # fmt: skip
def test_mapping_table(record: AuthRecord, expected: tuple[str, str, str, str, str]) -> None:
    event = map_one(record)
    assert (
        event["category"],
        event["action"],
        event["outcome"],
        event["severity"],
        event["source_app"],
    ) == expected


def test_every_record_kind_is_mapped() -> None:
    """Adding a RecordKind without a mapping must fail a test, not production."""
    samples: dict[RecordKind, AuthRecord | WebAccessRecord | WebErrorRecord] = {
        RecordKind.SSH_ACCEPTED: rec(RecordKind.SSH_ACCEPTED, **USER),
        RecordKind.SSH_FAILED: rec(RecordKind.SSH_FAILED, **USER),
        RecordKind.SSH_INVALID_USER: rec(RecordKind.SSH_INVALID_USER, **USER),
        RecordKind.SSH_MAX_AUTH: rec(RecordKind.SSH_MAX_AUTH, **USER),
        RecordKind.SSH_PREAUTH_CLOSE: rec(RecordKind.SSH_PREAUTH_CLOSE, **USER),
        RecordKind.PAM_AUTH_FAILURE: rec(RecordKind.PAM_AUTH_FAILURE, pam_service="login"),
        RecordKind.SUDO_COMMAND: rec(RecordKind.SUDO_COMMAND, command="/bin/x"),
        RecordKind.SUDO_FAILURE: rec(RecordKind.SUDO_FAILURE, failure_reason="not_in_sudoers"),
        RecordKind.SU_SUCCESS: rec(RecordKind.SU_SUCCESS, target_user="a"),
        RecordKind.SU_FAILURE: rec(RecordKind.SU_FAILURE, target_user="a"),
        RecordKind.WEB_ACCESS: web_access(status=404),
        RecordKind.WEB_ERROR: web_error(client_ip="203.0.113.9"),
    }
    assert set(samples) == set(RecordKind)
    mapper = EventMapper(settings(emit_preauth_close=True))
    for sample in samples.values():
        assert isinstance(mapper.map(sample, line="x", origin=origin()), Mapped)


def test_actions_cannot_trip_the_backend_denial_markers() -> None:
    """``access.repeated_denied`` matches action names containing these words."""
    markers = ("denied", "deny", "forbidden", "unauthorized", "unauthorised")
    events = [
        e
        for name in ("auth_iso.log", "auth_extra.log")
        for e in map_fixture(name, EventMapper(settings(emit_preauth_close=True)))[0]
    ]
    assert not any(m in e["action"] for e in events for m in markers)
    assert not any("logout" in e["action"] for e in events)  # would be excluded as a logout


# --- metadata --------------------------------------------------------------------------------


def test_username_and_host_metadata_across_kinds() -> None:
    cases = {
        RecordKind.SSH_ACCEPTED: rec(RecordKind.SSH_ACCEPTED, **USER),
        RecordKind.SSH_FAILED: rec(RecordKind.SSH_FAILED, **USER),
        RecordKind.SUDO_COMMAND: rec(RecordKind.SUDO_COMMAND, username="alice", command="/bin/x"),
        RecordKind.SU_FAILURE: rec(RecordKind.SU_FAILURE, username="alice", target_user="root"),
        RecordKind.PAM_AUTH_FAILURE: rec(RecordKind.PAM_AUTH_FAILURE, username="alice", pam_service="login"),
    }  # fmt: skip
    for record in cases.values():
        meta = map_one(record)["metadata"]
        assert meta["username"] == "alice"
        assert meta["host"] == "lab-host"
    assert "username" not in map_one(rec(RecordKind.SSH_PREAUTH_CLOSE, remote_ip="192.0.2.1"),
                                     EventMapper(settings(emit_preauth_close=True)))["metadata"]  # fmt: skip


def test_metadata_carries_ssh_details_and_flags_only_when_true() -> None:
    meta = map_one(rec(RecordKind.SSH_FAILED, invalid_user=True, **USER))["metadata"]
    assert meta["invalid_user"] is True
    assert (meta["port"], meta["auth_method"], meta["pid"], meta["program"]) == (
        22,
        "password",
        7,
        "sshd",
    )
    plain = map_one(rec(RecordKind.SSH_FAILED, **USER))["metadata"]
    assert not {"invalid_user", "suspicious_syntax", "timestamp_ambiguous"} & set(plain)
    flagged = map_one(
        rec(RecordKind.SSH_FAILED, timestamp_ambiguous=True, suspicious_syntax=True, **USER)
    )
    assert flagged["metadata"]["timestamp_ambiguous"] is True
    assert flagged["metadata"]["suspicious_syntax"] is True


def test_sudo_command_metadata_never_contains_arguments_by_default() -> None:
    parser = LineParser(UTC, clock=lambda: NOW)
    line = "2026-12-03T19:00:00+00:00 h sudo: alice : TTY=pts/0 ; PWD=/srv/secret ; USER=root ; COMMAND=/usr/bin/mysql --password=hunter2"
    result = parser.parse(line)
    assert isinstance(result, Parsed)
    event = map_one(result.record, line=line)
    assert event["metadata"]["command"] == "/usr/bin/mysql"
    assert "hunter2" not in json.dumps(event)
    assert "secret" not in json.dumps(event)


def test_sudo_arguments_opt_in_arrive_redacted() -> None:
    parser = LineParser(UTC, ParserOptions(sudo_log_args=True), clock=lambda: NOW)
    line = "2026-12-03T19:00:00+00:00 h sudo: alice : PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql --password=hunter2 -h db"
    result = parser.parse(line)
    assert isinstance(result, Parsed)
    event = map_one(result.record, EventMapper(settings(sudo_log_args=True)), line=line)
    assert "hunter2" not in json.dumps(event)
    assert "-h db" in event["metadata"]["command"]
    assert "raw" not in event  # raw is a separate opt-in


# --- fingerprints ----------------------------------------------------------------------------


def test_fingerprint_format_and_bounds() -> None:
    fp = fingerprint(HOST_ID, origin(123456789012))
    assert fp == f"lc1:{HOST_ID}:{GEN_A}:123456789012"
    assert is_valid_fingerprint(fp)
    assert len(fingerprint(HOST_ID, origin(2**63))) <= 90  # 19-digit offset: beyond any real log
    assert len(fp) <= 128


def test_fingerprints_are_stable_for_the_same_physical_line() -> None:
    first, _ = map_fixture("auth_iso.log", EventMapper(settings()))
    second, _ = map_fixture("auth_iso.log", EventMapper(settings()))  # a restart re-reads it
    assert [e["fingerprint"] for e in first] == [e["fingerprint"] for e in second]


def test_fingerprints_are_unique_across_a_whole_capture() -> None:
    events, _ = map_fixture("auth_iso.log", EventMapper(settings(emit_preauth_close=True)))
    prints = [e["fingerprint"] for e in events]
    assert len(prints) == len(set(prints))


def test_identical_repeated_log_lines_are_not_collapsed() -> None:
    """Three byte-identical failed-login lines, as a brute-force run produces within a second."""
    line = (
        "2026-12-03T19:00:00+00:00 h sshd[5]: Failed password for root from 192.0.2.1 port 22 ssh2"
    )
    result = LineParser(UTC, clock=lambda: NOW).parse(line)
    assert isinstance(result, Parsed)
    mapper = EventMapper(settings())
    size = len(line.encode()) + 1
    events = [mapper.map(result.record, line=line, origin=origin(i * size)) for i in range(3)]
    prints = {e.event["fingerprint"] for e in events if isinstance(e, Mapped)}
    assert len(prints) == 3
    bodies = {json.dumps({k: v for k, v in e.event.items() if k != "fingerprint"}, sort_keys=True)
              for e in events if isinstance(e, Mapped)}  # fmt: skip
    assert len(bodies) == 1  # genuinely identical events, still three distinct fingerprints


def test_same_offset_in_a_new_file_generation_gets_a_new_fingerprint() -> None:
    """copytruncate/rotation: a legitimate new line at a previously used offset is not a duplicate."""
    line = (
        "2026-12-03T19:00:00+00:00 h sshd[5]: Failed password for root from 192.0.2.1 port 22 ssh2"
    )
    result = LineParser(UTC, clock=lambda: NOW).parse(line)
    assert isinstance(result, Parsed)
    mapper = EventMapper(settings())
    a = mapper.map(result.record, line=line, origin=LineOrigin(GEN_A, 0))
    b = mapper.map(result.record, line=line, origin=LineOrigin(GEN_B, 0))
    assert isinstance(a, Mapped)
    assert isinstance(b, Mapped)
    assert a.event["fingerprint"] != b.event["fingerprint"]


def test_different_hosts_sharing_a_key_do_not_collide() -> None:
    other = EventMapper(settings(host_id="f" * 32))
    one = map_one(rec(RecordKind.SSH_FAILED, **USER))
    two = map_one(rec(RecordKind.SSH_FAILED, **USER), other)
    assert one["fingerprint"] != two["fingerprint"]


@pytest.mark.parametrize(
    "generation", ["", "A" * 32, "g" * 32, "a" * 31, "a" * 33, "../" + "a" * 29]
)
def test_line_origin_rejects_bad_generation_ids(generation: str) -> None:
    with pytest.raises(ValueError, match="generation_id"):
        LineOrigin(generation, 0)


def test_line_origin_rejects_negative_offsets() -> None:
    with pytest.raises(ValueError, match="offset"):
        LineOrigin(GEN_A, -1)


@pytest.mark.parametrize("host_id", ["", "xyz", "A" * 32, "a" * 31])
def test_mapper_settings_reject_bad_host_ids(host_id: str) -> None:
    with pytest.raises(ValueError, match="host_id"):
        MapperSettings(host_id=host_id)


@pytest.mark.parametrize("host_ip", ["not-an-ip", "198.051.100.007", "2001:DB8::1", ""])
def test_mapper_settings_reject_non_canonical_host_ips(host_ip: str) -> None:
    with pytest.raises(ValueError, match="host_ip"):
        MapperSettings(host_id=HOST_ID, host_ip=host_ip)


# --- raw -------------------------------------------------------------------------------------

SUDO_LINE = (
    "2026-12-03T19:00:00+00:00 h sudo:    alice : TTY=pts/0 ; PWD=/srv/secret-dir ; USER=root ; "
    "COMMAND=/usr/bin/mysql --password=hunter2 -h db"
)


def test_raw_is_absent_by_default_and_when_enabled_sudo_arguments_and_pwd_are_removed() -> None:
    result = LineParser(UTC, clock=lambda: NOW).parse(SUDO_LINE)
    assert isinstance(result, Parsed)
    default = map_one(result.record, line=SUDO_LINE)
    assert "raw" not in default
    on = map_one(result.record, EventMapper(settings(include_raw=True)), line=SUDO_LINE)
    raw = on["raw"]
    assert raw.endswith("COMMAND=/usr/bin/mysql")
    for leaked in ("hunter2", "--password", "-h db", "secret-dir"):
        assert leaked not in raw
    assert "alice" in raw  # forensic value is kept


def test_raw_with_arguments_enabled_is_redacted() -> None:
    mapper = EventMapper(settings(include_raw=True, sudo_log_args=True))
    result = LineParser(UTC, ParserOptions(sudo_log_args=True), clock=lambda: NOW).parse(SUDO_LINE)
    assert isinstance(result, Parsed)
    raw = map_one(result.record, mapper, line=SUDO_LINE)["raw"]
    assert "hunter2" not in raw
    assert "-h db" in raw
    assert "secret-dir" not in raw


def test_raw_forged_command_marker_in_pwd_cannot_leak_arguments() -> None:
    line = (
        "2026-12-03T19:00:00+00:00 h sudo: alice : PWD=/x COMMAND=y ; USER=root ; "
        "COMMAND=/bin/tool --token=sekret123"
    )
    result = LineParser(UTC, clock=lambda: NOW).parse(line)
    assert isinstance(result, Parsed)
    raw = map_one(result.record, EventMapper(settings(include_raw=True)), line=line)["raw"]
    assert "sekret123" not in raw
    assert "--token" not in raw


def test_raw_for_ssh_lines_is_kept_but_credential_looking_text_is_redacted() -> None:
    line = "2026-12-03T19:00:00+00:00 h sshd[5]: Failed password for invalid user token=abcd1234 from 192.0.2.1 port 22 ssh2"
    result = LineParser(UTC, clock=lambda: NOW).parse(line)
    assert isinstance(result, Parsed)
    raw = map_one(result.record, EventMapper(settings(include_raw=True)), line=line + "\n")["raw"]
    assert "abcd1234" not in raw
    assert "Failed password" in raw
    assert not raw.endswith("\n")
    assert len(raw) <= 8192


def test_raw_is_bounded() -> None:
    long_user = "u" * 60
    line = f"2026-12-03T19:00:00+00:00 h sshd[5]: Failed password for {long_user} from 192.0.2.1 port 22 ssh2"
    result = LineParser(UTC, clock=lambda: NOW).parse(line)
    assert isinstance(result, Parsed)
    event = map_one(result.record, EventMapper(settings(include_raw=True)), line=line)
    assert len(event["raw"]) <= 8192


def test_dropped_events_never_expose_content() -> None:
    mapper = EventMapper(settings(host_ip=None))
    secret = "TOP-SECRET-USER"
    dropped = mapper.map(
        rec(RecordKind.SUDO_COMMAND, username=secret, command="/bin/x"),
        line=secret,
        origin=origin(),
    )
    assert isinstance(dropped, Dropped)
    assert secret not in repr(dropped)
