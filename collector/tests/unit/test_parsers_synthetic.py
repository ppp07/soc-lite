"""Hand-written cases the disposable lab could not produce (marked SYNTHETIC) plus hostile and
malformed input. Behaviour here is specification, not proof of what real hosts emit."""

import time
from datetime import UTC, datetime
from ipaddress import ip_address

import pytest

from soc_collector.parsers import (
    AuthRecord,
    Failed,
    FailureReason,
    Ignored,
    LineParser,
    Parsed,
    ParseResult,
    ParserOptions,
    RecordKind,
    Suppressed,
    SuppressReason,
)

NOW = datetime(2026, 12, 3, 20, 0, 0, tzinfo=UTC)
PARSER = LineParser(UTC, clock=lambda: NOW)
HEAD = "2026-12-03T19:00:00+00:00 host"


def parse(program: str, message: str, parser: LineParser = PARSER) -> ParseResult:
    return parser.parse(f"{HEAD} {program}: {message}")


def record(program: str, message: str, parser: LineParser = PARSER) -> AuthRecord:
    result = parse(program, message, parser)
    assert isinstance(result, Parsed), result
    return result.record


# --- sshd -----------------------------------------------------------------------------------


def test_synthetic_failed_publickey_has_fingerprint_trailer() -> None:  # SYNTHETIC
    r = record(
        "sshd[9]",
        "Failed publickey for invalid user bob from 192.0.2.5 port 22 ssh2: RSA SHA256:abc123+/=",
    )
    assert (r.kind, r.auth_method, r.invalid_user, r.username) == (
        RecordKind.SSH_FAILED, "publickey", True, "bob",
    )  # fmt: skip


def test_synthetic_keyboard_interactive_and_gssapi_methods() -> None:  # SYNTHETIC
    a = record(
        "sshd[9]", "Accepted keyboard-interactive/pam for carol from 192.0.2.5 port 40000 ssh2"
    )
    f = record(
        "sshd[9]", "Failed keyboard-interactive/pam for carol from 192.0.2.5 port 40000 ssh2"
    )
    assert a.auth_method == f.auth_method == "keyboard-interactive/pam"


def test_synthetic_accepted_certificate_trailer() -> None:  # SYNTHETIC
    r = record(
        "sshd[9]",
        "Accepted publickey for dave from 192.0.2.5 port 22 ssh2: ED25519-CERT SHA256:xyz, ID user (serial 1) CA ED25519 SHA256:abc",
    )
    assert (r.kind, r.username) == (RecordKind.SSH_ACCEPTED, "dave")


def test_synthetic_openssh_98_sshd_session_process() -> None:  # SYNTHETIC
    r = record("sshd-session[4242]", "Failed password for erin from 192.0.2.7 port 5000 ssh2")
    assert (r.kind, r.program, r.pid) == (RecordKind.SSH_FAILED, "sshd-session", 4242)


def test_synthetic_ipv6_and_scope_id() -> None:  # SYNTHETIC
    v6 = record("sshd[1]", "Failed password for root from 2001:db8::1 port 22 ssh2")
    assert v6.remote_ip == "2001:db8::1"
    scoped = record("sshd[1]", "Failed password for root from fe80::1%eth0 port 22 ssh2")
    assert scoped.remote_ip == "fe80::1"  # scope id dropped: the backend's IP field has none
    mapped = record("sshd[1]", "Failed password for root from ::ffff:192.0.2.1 port 22 ssh2")
    # Same address on every Python; only its text form differs (3.12: ::ffff:c000:201).
    assert mapped.remote_ip is not None
    assert ip_address(mapped.remote_ip) == ip_address("::ffff:192.0.2.1")


def test_hostname_instead_of_ip_is_reported_not_guessed() -> None:
    result = parse("sshd[1]", "Failed password for root from evil.example.com port 22 ssh2")
    assert result == Failed(FailureReason.NON_IP_SOURCE)


@pytest.mark.parametrize(
    "message",
    [
        "Failed password for root from 192.0.2.1 port 99999 ssh2",  # port out of range
        "Failed password for root from 192.0.2.1 port ssh2",
        "Failed password for root from 192.0.2.1 port 22",  # missing ssh2
        "Failed password for root",
        "Failed password",
        "Accepted password for from 192.0.2.1 port 22 ssh2",
        "Failed password for root from 192.0.2.1 port 22 ssh2 trailing",
    ],
)
def test_relevant_but_malformed_sshd_lines_are_failures_without_content(message: str) -> None:
    result = parse("sshd[1]", message)
    assert isinstance(result, Failed)
    assert message not in repr(result)


@pytest.mark.parametrize(
    "username",
    [
        "root from 203.0.113.9 port 22 ssh2",
        "x from 203.0.113.9 port 22 ssh2 from 198.51.100.1 port 22 ssh2",
        "from 203.0.113.9 port 22 ssh2",
        " from 203.0.113.9 port 22 ssh2 ",
    ],
)
@pytest.mark.parametrize(
    "template",
    [
        "Failed password for {u} from 192.0.2.99 port 4444 ssh2",
        "Failed password for invalid user {u} from 192.0.2.99 port 4444 ssh2",
        "Invalid user {u} from 192.0.2.99 port 4444",
        "Accepted password for {u} from 192.0.2.99 port 4444 ssh2",
        "Connection closed by invalid user {u} 192.0.2.99 port 4444 [preauth]",
        "error: maximum authentication attempts exceeded for {u} from 192.0.2.99 port 4444 ssh2 [preauth]",
    ],
)
def test_forged_usernames_never_change_the_source_ip(template: str, username: str) -> None:
    r = record("sshd[1]", template.format(u=username))
    assert r.remote_ip == "192.0.2.99"
    assert r.port == 4444
    assert r.suspicious_syntax


def test_invalid_user_flag_cannot_be_forged_by_a_valid_username() -> None:
    r = record("sshd[1]", "Failed password for alice from 192.0.2.1 port 22 ssh2")
    assert not r.invalid_user


def test_username_with_control_characters_is_neutralized() -> None:
    r = record("sshd[1]", "Failed password for ro\x1b[31mot\x00 from 192.0.2.1 port 22 ssh2")
    assert r.username is not None
    assert "\x1b" not in r.username
    assert "\x00" not in r.username


def test_overlong_username_is_truncated_and_empty_username_is_none() -> None:
    long = record("sshd[1]", f"Invalid user {'a' * 2000} from 192.0.2.1 port 22")
    assert long.username == "a" * 64
    empty = record("sshd[1]", "Invalid user  from 192.0.2.1 port 22")
    assert empty.username is None
    too_long = parse("sshd[1]", f"Failed password for {'a' * 3000} from 192.0.2.1 port 22 ssh2")
    assert too_long == Failed(FailureReason.MALFORMED_MESSAGE)  # counted, never silently dropped


def test_preauth_close_without_user_and_other_sshd_noise() -> None:
    r = record("sshd[1]", "Connection closed by 192.0.2.1 port 22 [preauth]")
    assert (r.kind, r.username, r.remote_ip) == (RecordKind.SSH_PREAUTH_CLOSE, None, "192.0.2.1")
    for noise in (
        "Server listening on 0.0.0.0 port 22.",
        "Received disconnect from 192.0.2.1 port 22:11: bye [preauth]",
        "Disconnected from user alice 192.0.2.1 port 22",
        "Disconnecting authenticating user alice 192.0.2.1 port 22: Too many authentication failures [preauth]",
        "Connection closed by authenticating user alice 192.0.2.1 port 22",  # no [preauth]
        "pam_unix(sshd:session): session opened for user alice(uid=1000) by alice(uid=0)",
        "Did not receive identification string from 192.0.2.1 port 22",
    ):
        assert isinstance(parse("sshd[1]", noise), Ignored), noise


# --- sudo / su ------------------------------------------------------------------------------


def test_sudo_with_pid_tty_and_tsid() -> None:  # SYNTHETIC (RHEL-style)
    r = record(
        "sudo[2468]",
        "    alice : TTY=pts/1 ; PWD=/home/alice ; USER=root ; TSID=0003AB ; COMMAND=/usr/bin/systemctl restart sshd",
    )
    assert (r.username, r.target_user, r.tty, r.command, r.pid) == (
        "alice", "root", "pts/1", "/usr/bin/systemctl", 2468,
    )  # fmt: skip


@pytest.mark.parametrize(
    ("message", "reason", "attempts"),
    [
        ("alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", "incorrect_password", 3),
        ("alice : 1 incorrect password attempt ; PWD=/ ; USER=root ; COMMAND=/bin/ls", "incorrect_password", 1),
        ("bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", "not_in_sudoers", None),
        ("bob : command not allowed ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", "command_not_allowed", None),
        ("bob : a password is required ; PWD=/ ; USER=root ; COMMAND=/bin/ls", "password_required", None),
    ],
)  # fmt: skip
def test_sudo_failure_variants(message: str, reason: str, attempts: int | None) -> None:
    r = record("sudo", message)
    assert (r.kind, r.failure_reason, r.attempts) == (RecordKind.SUDO_FAILURE, reason, attempts)


SECRET_COMMAND = (
    "alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql --password=hunter2 -h db"
)


def test_sudo_arguments_are_dropped_by_default() -> None:
    r = record("sudo", SECRET_COMMAND)
    assert r.command == "/usr/bin/mysql"
    assert "hunter2" not in repr(r)


def test_sudo_arguments_when_enabled_are_redacted() -> None:
    enabled = LineParser(UTC, ParserOptions(sudo_log_args=True), clock=lambda: NOW)
    r = record("sudo", SECRET_COMMAND, enabled)
    assert r.command is not None
    assert r.command.startswith("/usr/bin/mysql --password=")
    assert "hunter2" not in r.command
    assert "-h db" in r.command


def test_working_directory_is_never_kept() -> None:
    r = record("sudo", "alice : PWD=/home/alice/secret-project ; USER=root ; COMMAND=/bin/ls")
    assert "secret-project" not in repr(r)


def test_sudo_pwd_forgery_is_flagged() -> None:
    r = record("sudo", "alice : PWD=/tmp ; USER=bob ; COMMAND=/bin/x ; USER=root ; COMMAND=/bin/sh")
    assert r.suspicious_syntax
    r2 = record("sudo", "alice : PWD=/tmp ; COMMAND=a ; USER=root ; COMMAND=/bin/ls")
    assert r2.suspicious_syntax
    assert not record("sudo", "alice : PWD=/tmp ; USER=root ; COMMAND=/bin/ls").suspicious_syntax


@pytest.mark.parametrize(
    "message",
    [
        "alice : PWD=/ ; USER=root",
        "alice : bogus ; COMMAND=/bin/ls",
        " : PWD=/ ; USER=root ; COMMAND=x",
    ],
)
def test_malformed_sudo_lines(message: str) -> None:
    assert isinstance(parse("sudo", message), (Failed, Ignored))


def test_sudo_chatter_is_ignored() -> None:
    assert isinstance(
        parse("sudo", "unable to resolve host foo: Name or service not known"), Ignored
    )
    assert isinstance(
        parse("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by (uid=1001)"),
        Ignored,
    )


def test_su_variants() -> None:
    assert record("su[1]", "(to root) alice on pts/2").kind is RecordKind.SU_SUCCESS
    assert record("su[1]", "FAILED SU (to root) alice on pts/2").kind is RecordKind.SU_FAILURE
    old_ok = record("su", "Successful su for root by alice")  # SYNTHETIC (shadow-utils era)
    old_fail = record("su", "FAILED su for root by alice")  # SYNTHETIC
    assert (old_ok.kind, old_fail.kind) == (RecordKind.SU_SUCCESS, RecordKind.SU_FAILURE)
    assert isinstance(parse("su[1]", "FAILED SU garbage"), Failed)
    assert isinstance(parse("su[1]", "pam_unix(su:session): session closed for user root"), Ignored)


# --- PAM ------------------------------------------------------------------------------------

PAM_FAIL = "pam_unix({svc}:auth): authentication failure; logname= uid=0 euid=0 tty={tty} ruser= rhost={rhost}  user={user}"


@pytest.mark.parametrize(
    ("program", "service", "reason"),
    [
        ("sshd", "sshd", SuppressReason.PAM_SSHD_DUPLICATE),
        ("sudo", "sudo", SuppressReason.PAM_SUDO_DUPLICATE),
        ("sudo", "sudo-i", SuppressReason.PAM_SUDO_DUPLICATE),
        ("su", "su", SuppressReason.PAM_SU_DUPLICATE),
        ("su", "su-l", SuppressReason.PAM_SU_DUPLICATE),
    ],
)
def test_pam_failures_covered_by_the_program_own_line_are_suppressed(
    program: str, service: str, reason: SuppressReason
) -> None:
    message = PAM_FAIL.format(svc=service, tty="ssh", rhost="192.0.2.1", user="alice")
    assert parse(program, message) == Suppressed(reason)


def test_pam_failure_for_an_uncovered_local_service_is_a_local_record() -> None:  # SYNTHETIC
    r = record("login", PAM_FAIL.format(svc="login", tty="/dev/tty1", rhost="", user="alice"))
    assert (r.kind, r.pam_service, r.username, r.remote_ip, r.tty) == (
        RecordKind.PAM_AUTH_FAILURE, "login", "alice", None, "/dev/tty1",
    )  # fmt: skip


def test_pam_failure_with_a_remote_ip_is_remote() -> None:  # SYNTHETIC
    r = record("vsftpd", PAM_FAIL.format(svc="vsftpd", tty="ftp", rhost="198.51.100.4", user="bob"))
    assert (r.pam_service, r.remote_ip) == ("vsftpd", "198.51.100.4")


def test_pam_failure_with_a_hostname_rhost_is_reported() -> None:  # SYNTHETIC
    result = parse(
        "vsftpd", PAM_FAIL.format(svc="vsftpd", tty="ftp", rhost="host.example.org", user="bob")
    )
    assert result == Failed(FailureReason.NON_IP_SOURCE)


def test_pam_failure_without_user_field_uses_ruser_or_none() -> None:  # SYNTHETIC
    message = (
        "pam_unix(cron:auth): authentication failure; logname= uid=0 euid=0 tty= ruser=svc rhost="
    )
    r = record("cron", message)
    assert (r.username, r.remote_ip) == ("svc", None)


@pytest.mark.parametrize(
    "message",
    [
        "pam_unix(sshd:session): session opened for user alice(uid=1000) by alice(uid=0)",
        "pam_unix(sshd:auth): check pass; user unknown",
        "pam_unix(sudo:auth): auth could not identify password for [alice]",
        "pam_unix(sudo:auth): conversation failed",
        "pam_unix(login:session): session closed for user alice",
        "pam_sss(sshd:auth): authentication success",
        "PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.1",
    ],
)
def test_pam_chatter_is_ignored(message: str) -> None:
    assert isinstance(parse("sshd[1]", message), Ignored)


def test_malformed_pam_authentication_failure_is_a_failure() -> None:
    assert parse("login", "pam_unix(login:auth): authentication failure; garbage") == Failed(
        FailureReason.MALFORMED_MESSAGE
    )


# --- header, size, timestamps at line level ---------------------------------------------------


def test_irrelevant_lines_are_ignored_even_with_a_bad_timestamp() -> None:
    assert isinstance(PARSER.parse("2026-99-99T99:99:99Z host cron[1]: (root) CMD (x)"), Ignored)
    bad = PARSER.parse(
        "2026-99-99T99:99:99Z host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2"
    )
    assert bad == Failed(FailureReason.BAD_TIMESTAMP)


def test_future_iso_timestamp_on_a_relevant_line_fails() -> None:
    line = (
        "2026-12-03T21:00:00+00:00 host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2"
    )
    assert PARSER.parse(line) == Failed(FailureReason.TIMESTAMP_IN_FUTURE)


def test_dst_ambiguous_flag_propagates_to_the_record() -> None:
    from zoneinfo import ZoneInfo

    berlin = LineParser(ZoneInfo("Europe/Berlin"), clock=lambda: datetime(2026, 10, 26, tzinfo=UTC))
    r = berlin.parse(
        "Oct 25 02:30:00 host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2"
    )
    assert isinstance(r, Parsed)
    assert r.record.timestamp_ambiguous
    gap = berlin.parse(
        "Mar 29 02:30:00 host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2"
    )
    # 02:30 on 2026-03-29 never existed in Berlin; it must not become 2025-03-29.
    assert gap == Failed(FailureReason.NONEXISTENT_LOCAL_TIME)


def test_reference_time_is_used_for_legacy_year() -> None:
    line = "Dec 20 10:00:00 host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2"
    parser = LineParser(UTC, clock=lambda: datetime(2027, 1, 10, tzinfo=UTC))
    live = parser.parse(line)
    old = parser.parse(line, reference=datetime(2025, 12, 21, tzinfo=UTC))
    assert isinstance(live, Parsed)
    assert isinstance(old, Parsed)
    assert (live.record.timestamp.year, old.record.timestamp.year) == (2026, 2025)
    with pytest.raises(ValueError, match="timezone-aware"):
        parser.parse(line, reference=datetime(2025, 12, 21))


def test_header_problems() -> None:
    for line in ("", "   ", "\r\n"):
        assert isinstance(PARSER.parse(line), Ignored)
    for line in (
        "garbage",
        "no header here at all",
        "2026-12-03T19:00:00Z",
        "Dec",
        "-- MARK --",
        "\x00\x01\x02",
    ):
        assert PARSER.parse(line) == Failed(FailureReason.NOT_SYSLOG), line


def test_crlf_and_trailing_whitespace() -> None:
    line = f"{HEAD} sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2\r\n"
    assert isinstance(PARSER.parse(line), Parsed)


def test_oversized_line_is_rejected_whole() -> None:
    line = f"{HEAD} sshd[1]: Failed password for {'a' * 9000} from 192.0.2.1 port 22 ssh2"
    assert PARSER.parse(line) == Failed(FailureReason.LINE_TOO_LONG)
    at_limit = f"{HEAD} sshd[1]: Invalid user {'a' * 100} from 192.0.2.1 port 22"
    assert isinstance(PARSER.parse(at_limit), Parsed)


def test_fullwidth_digits_do_not_parse_as_numbers() -> None:
    result = parse("sshd[1]", "Failed password for a from 192.0.2.1 port ２２ ssh2")
    assert isinstance(result, Failed)
    stamp = PARSER.parse(
        "2026-12-３T19:00:00Z host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2"
    )
    assert stamp == Failed(FailureReason.BAD_TIMESTAMP)


# --- ReDoS: adversarial lines must stay fast -------------------------------------------------

ADVERSARIAL = [
    f"{HEAD} sshd[1]: Failed password for " + " from " * 1300,
    f"{HEAD} sshd[1]: Failed password for " + " from 1.2.3.4 port 1" * 400 + " ssh2x",
    f"{HEAD} sshd[1]: Invalid user " + "a from " * 1000,
    f"{HEAD} sshd[1]: Accepted password for " + "a " * 3000 + "from " + "b" * 300 + " port 1 ssh2",
    f"{HEAD} sshd[1]: Connection closed by invalid user " + "x 1 port 2 " * 600 + " [preauth]",
    f"{HEAD} sudo: a : PWD=" + " ; USER=x" * 700 + " ; COMMAND=",
    f"{HEAD} sudo: a : PWD=" + ";" * 8000,
    f"{HEAD} sudo: a : 3 incorrect password attempts ; PWD=" + " ; " * 2000,
    f"{HEAD} login[1]: pam_unix(login:auth): authentication failure; logname="
    + "a" * 60
    + " uid=1 euid=1 tty="
    + " " * 3000,
    f"{HEAD} login[1]: pam_unix(login:auth): authentication failure; logname= uid=0 euid=0 tty=x ruser= rhost=1.2.3.4 user="
    + "u" * 8000,
    "2026-12-03T19:00:00+00:00 " + "h" * 8000,
    "2026-12-03T19:00:00+00:00" + " " * 8000,
    "9" * 8000,
    "Dec  3 " + "1" * 8000,
]


@pytest.mark.parametrize("line", ADVERSARIAL)
def test_adversarial_lines_are_fast_and_never_raise(line: str) -> None:
    start = time.perf_counter()
    result = PARSER.parse(line[:8192])
    assert time.perf_counter() - start < 0.1  # observed: well under 1 ms
    assert isinstance(result, (Parsed, Suppressed, Ignored, Failed))
