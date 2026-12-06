"""nginx access/error parsers, request targets, redaction and adversarial input (ADR-0015)."""

import random
import time
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from soc_collector.parsers import (
    COMBINED,
    COMMON,
    Failed,
    FailureReason,
    FormatError,
    Ignored,
    WebAccessParser,
    WebAccessRecord,
    WebErrorParser,
    WebErrorRecord,
    WebParsed,
    resolve_format,
)
from soc_collector.parsers.webformat import compile_format
from soc_collector.parsers.webtarget import (
    client_ip,
    is_secret_key,
    parse_request_line,
    redact_query,
    redact_referrer,
    redact_web_raw,
    split_target,
)

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
ACCESS = WebAccessParser(clock=lambda: NOW)
ERROR = WebErrorParser(ZoneInfo("UTC"), clock=lambda: NOW)
STAMP = "[05/Dec/2026:10:00:00 +0000]"


def combined(
    *,
    ip: str = "203.0.113.9",
    user: str = "-",
    request: str = "GET /index.html HTTP/1.1",
    status: str = "200",
    size: str = "612",
    referrer: str = "-",
    agent: str = "curl/8.0",
    stamp: str = STAMP,
) -> str:
    return f'{ip} - {user} {stamp} "{request}" {status} {size} "{referrer}" "{agent}"'


def parsed_access(line: str) -> WebAccessRecord:
    result = ACCESS.parse(line)
    assert isinstance(result, WebParsed), result
    assert isinstance(result.record, WebAccessRecord)
    return result.record


# ----------------------------------------------------------------- access: the happy paths


def test_combined_line() -> None:
    record = parsed_access(combined(referrer="https://example.org/a", user="alice"))
    assert record.remote_ip == "203.0.113.9"
    assert (record.method, record.path, record.http_version) == ("GET", "/index.html", "1.1")
    assert record.status == 200
    assert record.bytes_sent == 612
    assert record.username == "alice"
    assert record.user_agent == "curl/8.0"
    assert record.referrer == "https://example.org/a"
    assert record.timestamp == datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
    assert not record.malformed_request


def test_common_format_has_no_referrer_or_agent() -> None:
    parser = WebAccessParser(COMMON, clock=lambda: NOW)
    result = parser.parse(f'203.0.113.9 - - {STAMP} "GET / HTTP/1.1" 404 0')
    assert isinstance(result, WebParsed)
    assert isinstance(result.record, WebAccessRecord)
    assert result.record.status == 404
    assert result.record.user_agent is None


def test_custom_template_with_iso_time_and_timing() -> None:
    fmt = compile_format(
        '$remote_addr - $remote_user $time_iso8601 "$request" $status '
        '$body_bytes_sent $request_time "$http_user_agent" "$upstream_response_time"'
    )
    parser = WebAccessParser(fmt, clock=lambda: NOW)
    result = parser.parse(
        '198.51.100.7 - - 2026-12-05T10:00:00+01:00 "POST /api HTTP/2.0" 502 10 0.250 "ua" "0.1, 0.2"'
    )
    assert isinstance(result, WebParsed)
    assert isinstance(result.record, WebAccessRecord)
    assert result.record.timestamp == datetime(2026, 12, 5, 9, 0, tzinfo=UTC)
    assert result.record.request_time == 0.25
    assert result.record.upstream_time == 0.2


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2001:db8::1", "2001:db8::1"),
        ("::ffff:192.0.2.9", "192.0.2.9"),
        ("::1", "::1"),
    ],
)
def test_ipv4_and_ipv6_clients(raw: str, expected: str) -> None:
    assert parsed_access(combined(ip=raw)).remote_ip == expected


def test_ipv4_mapped_is_flagged() -> None:
    assert parsed_access(combined(ip="::ffff:192.0.2.9")).ipv4_mapped
    assert not parsed_access(combined()).ipv4_mapped


@pytest.mark.parametrize("ip", ["unix:", "example.com", "999.1.1.1", "-"])
def test_non_ip_client_is_a_counted_failure(ip: str) -> None:
    assert ACCESS.parse(combined(ip=ip)) == Failed(FailureReason.NON_IP_SOURCE)


# ----------------------------------------------------------------- access: timestamps / status


@pytest.mark.parametrize(
    "stamp",
    [
        "[32/Dec/2026:10:00:00 +0000]",
        "[05/Foo/2026:10:00:00 +0000]",
        "[05/Dec/2026:25:00:00 +0000]",
        "[05/Dec/2026:10:00:00 +9999]",
        "[05-Dec-2026 10:00:00 +0000]",
        "[05/Dec/1969:10:00:00 +0000]",
    ],
)
def test_bad_timestamps_are_failures(stamp: str) -> None:
    result = ACCESS.parse(combined(stamp=stamp))
    assert isinstance(result, Failed)
    assert result.reason in {FailureReason.BAD_TIMESTAMP, FailureReason.TIMESTAMP_IN_FUTURE}


def test_future_timestamp_is_rejected() -> None:
    result = ACCESS.parse(combined(stamp="[05/Dec/2030:10:00:00 +0000]"))
    assert result == Failed(FailureReason.TIMESTAMP_IN_FUTURE)


def test_offsets_are_converted() -> None:
    record = parsed_access(combined(stamp="[05/Dec/2026:10:00:00 -0530]"))
    assert record.timestamp == datetime(2026, 12, 5, 15, 30, tzinfo=UTC)


@pytest.mark.parametrize("status", ["99", "600", "20x", "2000", "-", "000", "０２００"])
def test_bad_status_is_a_failure(status: str) -> None:
    result = ACCESS.parse(combined(status=status))
    assert isinstance(result, Failed)
    assert result.reason in {FailureReason.BAD_STATUS, FailureReason.MALFORMED_MESSAGE}


@pytest.mark.parametrize("size", ["12x", "-5", "1e3"])
def test_bad_size_is_malformed(size: str) -> None:
    assert ACCESS.parse(combined(size=size)) == Failed(FailureReason.MALFORMED_MESSAGE)


def test_dash_size_is_none() -> None:
    assert parsed_access(combined(size="-")).bytes_sent is None


# ----------------------------------------------------------------- access: size and blank


def test_blank_lines_are_ignored() -> None:
    assert ACCESS.parse("") == Ignored()
    assert ACCESS.parse("   \r\n") == Ignored()


def test_oversized_line_is_counted_not_parsed() -> None:
    line = combined(request="GET /" + "a" * 20000 + " HTTP/1.1")
    assert ACCESS.parse(line) == Failed(FailureReason.LINE_TOO_LONG)


def test_long_path_is_truncated_and_flagged() -> None:
    record = parsed_access(combined(request="GET /" + "a" * 2000 + " HTTP/1.1"))
    assert record.path is not None
    assert len(record.path) == 512
    assert record.path_truncated


def test_long_query_is_truncated_and_flagged() -> None:
    record = parsed_access(combined(request="GET /x?q=" + "b" * 2000 + " HTTP/1.1"))
    assert record.query is not None
    assert len(record.query) == 512
    assert record.query_truncated


def test_long_user_agent_is_bounded() -> None:
    record = parsed_access(combined(agent="A" * 5000))
    assert record.user_agent is not None
    assert len(record.user_agent) <= 256


# ----------------------------------------------------------------- access: requests


@pytest.mark.parametrize("request_text", ["-", "\\x16\\x03\\x01", "GET", "GE T / x y z"])
def test_unparseable_request_is_flagged_not_failed(request_text: str) -> None:
    record = parsed_access(combined(request=request_text, status="400"))
    assert record.malformed_request
    assert record.method is None
    assert record.path is None
    assert record.query is None


def test_an_empty_request_field_is_a_malformed_request_not_a_malformed_line() -> None:
    """Observed on real nginx: a client that sent only a blank line is logged as ``"" 400 0``."""
    record = parsed_access(combined(request="", status="400", size="0", agent="-"))
    assert record.malformed_request
    assert (record.method, record.path, record.query) == (None, None, None)
    assert record.status == 400
    assert record.user_agent is None


def test_several_spaces_after_the_method_are_tolerated_like_nginx_does() -> None:
    """Observed on real nginx: ``GET  /ok HTTP/1.1`` is served (200)."""
    record = parsed_access(combined(request="GET  /ok HTTP/1.1", status="200"))
    assert (record.method, record.path, record.malformed_request) == ("GET", "/ok", False)
    assert parsed_access(combined(request="GET /a b HTTP/1.1")).malformed_request  # still bad


def test_http09_has_no_version() -> None:
    record = parsed_access(combined(request="GET /old"))
    assert record.path == "/old"
    assert record.http_version is None


def test_connect_takes_an_authority() -> None:
    record = parsed_access(combined(request="CONNECT example.com:443 HTTP/1.1", status="400"))
    assert (record.method, record.path) == ("CONNECT", "example.com:443")


def test_absolute_form_drops_scheme_authority_and_userinfo() -> None:
    record = parsed_access(combined(request="GET http://u:pw@evil.example/a?x=1 HTTP/1.1"))
    assert record.path == "/a"
    assert record.query == "x=1"


def test_path_is_not_decoded_or_normalized() -> None:
    record = parsed_access(combined(request="GET /a/../%2e%2e/etc/passwd HTTP/1.1"))
    assert record.path == "/a/../%2e%2e/etc/passwd"


def test_hex_escaped_control_bytes_stay_escaped() -> None:
    record = parsed_access(combined(request="GET /a\\x00b\\x0d\\x0aX HTTP/1.1"))
    assert record.path == "/a\\x00b\\x0d\\x0aX"


def test_unicode_and_control_chars_are_cleaned() -> None:
    record = parsed_access(combined(agent="ua\x07‮\u0000x"))
    assert record.user_agent is not None
    assert "\x07" not in record.user_agent
    assert record.user_agent.isprintable()


# ----------------------------------------------------------------- access: injection


def test_forged_second_line_in_remote_user_is_data_not_structure() -> None:
    forged = 'x [05/Dec/2026:00:00:00 +0000] "GET /admin HTTP/1.1" 200 5 "-" "-" y'
    record = parsed_access(combined(user=forged, request="GET /real HTTP/1.1", status="404"))
    assert record.path == "/real"
    assert record.status == 404
    assert record.timestamp == datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
    assert record.suspicious_syntax
    assert record.username is not None
    assert len(record.username) <= 64


def test_user_with_brackets_and_quotes_is_flagged() -> None:
    assert parsed_access(combined(user="a[b")).suspicious_syntax
    assert parsed_access(combined(user="a\\x22b")).suspicious_syntax is False


def test_overlong_user_is_flagged_and_bounded() -> None:
    record = parsed_access(combined(user="u" * 500))
    assert record.suspicious_syntax
    assert record.username is not None
    assert len(record.username) <= 64


def test_unescaped_quote_in_a_quoted_field_is_malformed() -> None:
    line = combined(agent='evil" 200 1 "x')
    assert ACCESS.parse(line) == Failed(FailureReason.MALFORMED_MESSAGE)


def test_garbage_is_malformed() -> None:
    for line in ("garbage", "- - -", '"""', "[]"):
        assert ACCESS.parse(line) == Failed(FailureReason.MALFORMED_MESSAGE)


# ----------------------------------------------------------------- redaction


def test_secret_query_values_are_redacted_but_names_are_kept() -> None:
    record = parsed_access(
        combined(request="GET /cb?access_token=abc123&user=bob&password=hunter2&id=1 HTTP/1.1")
    )
    assert record.query == "access_token=***&user=bob&password=***&id=1"


def test_sql_injection_evidence_survives() -> None:
    record = parsed_access(combined(request="GET /p?id=1'%20OR%20'1'='1 HTTP/1.1"))
    assert record.query == "id=1'%20OR%20'1'='1"


@pytest.mark.parametrize(
    "name", ["%74oken", "%2574oken", "API_KEY", "x-api-key", "accessToken", "sid"]
)
def test_encoded_and_cased_secret_names_are_caught(name: str) -> None:
    assert is_secret_key(name)


@pytest.mark.parametrize("name", ["keyword", "monkeys", "id", "q", "author", "page"])
def test_ordinary_names_are_not_secrets(name: str) -> None:
    assert not is_secret_key(name)


def test_opaque_values_are_redacted_under_any_name() -> None:
    text, _ = redact_query("x=" + "a1B2c3D4" * 5)
    assert text == "x=***"
    text, _ = redact_query("x=" + "A" * 64)
    assert text == "x=" + "A" * 64  # overflow padding is evidence


def test_jwt_is_redacted() -> None:
    text, _ = redact_query("t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig")
    assert text == "t=***"


def test_referrer_loses_userinfo_and_query_secrets() -> None:
    value = redact_referrer("https://u:pw@example.org/p?token=abc&q=1")
    assert value == "https://example.org/p?token=***&q=1"
    assert redact_referrer("-") is None


def test_raw_redaction() -> None:
    raw = redact_web_raw(
        combined(request="GET /x?password=hunter2 HTTP/1.1", referrer="http://a:b@h/")
    )
    assert "hunter2" not in raw
    assert ":b@" not in raw
    assert len(redact_web_raw("x" * 20000)) == 8192


def test_headers_other_than_agent_and_referrer_are_rejected_in_templates() -> None:
    for var in ("$http_cookie", "$http_authorization", "$http_x_real_ip", "$cookie_sid"):
        with pytest.raises(FormatError, match="credentials"):
            compile_format(f'$remote_addr - $remote_user [$time_local] "$request" $status "{var}"')


# ----------------------------------------------------------------- formats


@pytest.mark.parametrize(
    "template",
    [
        "",
        "$remote_addr",
        "$remote_addr $remote_addr [$time_local] $request $status",
        '$remote_addr [$time_local] "$request" $status$body_bytes_sent',
        '$remote_addr [$time_local] "$request" $nonsense $status',
        "$remote_addr [$time_local] $request $status",  # request unquoted
        "$",
        "${remote_addr",
        "x" * 2000,
    ],
)
def test_bad_templates_are_rejected_at_compile_time(template: str) -> None:
    with pytest.raises(FormatError):
        compile_format(template)


def test_resolve_format() -> None:
    assert resolve_format("combined") is COMBINED
    assert resolve_format("common") is COMMON
    with pytest.raises(FormatError):
        resolve_format("main")


# ----------------------------------------------------------------- client_ip / targets


def test_client_ip_helper() -> None:
    assert client_ip("[2001:db8::1]") == ("2001:db8::1", False)
    assert client_ip("::ffff:10.0.0.1") == ("10.0.0.1", True)
    assert client_ip("nope") is None


def test_split_target_rejects_non_targets() -> None:
    for value in ("", "relative/path", "javascript:alert(1)", "http://"):
        assert split_target(value) is None or value == "http://"


def test_parse_request_line_never_raises_on_odd_input() -> None:
    for value in ("\x00", "\ud800", " ", "  ", "GET  /", "GET / HTTP/1.1 extra", "A" * 100000):
        info = parse_request_line(value)
        assert info.malformed or info.path is not None


# ----------------------------------------------------------------- error log


def error_line(message: str, *, level: str = "error", stamp: str = "2026/12/05 10:00:00") -> str:
    return f"{stamp} [{level}] 12#13: {message}"


def parsed_error(line: str) -> WebErrorRecord:
    result = ERROR.parse(line)
    assert isinstance(result, WebParsed), result
    assert isinstance(result.record, WebErrorRecord)
    return result.record


def test_error_with_trailer() -> None:
    line = error_line(
        '*7 open() "/var/www/x" failed (2: No such file or directory), client: 203.0.113.9, '
        'server: example.com, request: "GET /x?token=abc HTTP/1.1", host: "example.com", '
        'referrer: "http://u:p@r/"'
    )
    record = parsed_error(line)
    assert record.level == "error"
    assert (record.pid, record.tid, record.connection_id) == (12, 13, 7)
    assert record.error_kind == "file_not_found"
    assert record.client_ip == "203.0.113.9"
    assert record.server == "example.com"
    assert (record.method, record.path, record.query) == ("GET", "/x", "token=***")
    assert record.host == "example.com"
    assert record.referrer == "http://r/"
    assert not record.suspicious_syntax
    assert "failed" in record.message
    assert "client:" not in record.message


def test_error_without_client_is_a_local_condition() -> None:
    record = parsed_error(error_line("signal process started", level="notice"))
    assert record.client_ip is None
    assert not record.suspicious_syntax
    assert record.connection_id is None


def test_error_local_time_uses_the_configured_zone_and_dst_flag() -> None:
    zone = WebErrorParser(ZoneInfo("Europe/Berlin"), clock=lambda: NOW)
    result = zone.parse(error_line("x", stamp="2026/10/25 02:30:00"))
    assert isinstance(result, WebParsed)
    assert isinstance(result.record, WebErrorRecord)
    assert result.record.timestamp_ambiguous  # clocks went back; the earlier instant is used
    gap = zone.parse(error_line("x", stamp="2026/03/29 02:30:00"))
    assert gap == Failed(FailureReason.NONEXISTENT_LOCAL_TIME)


@pytest.mark.parametrize(
    "line",
    [
        "garbage",
        "2026/12/05 10:00:00 [bogus] 1#1: x",
        "2026/13/05 10:00:00 [error] 1#1: x",
        "2026/12/05 10:00:00 [error] x#1: x",
        "2026/12/05 10:00:00 error 1#1: x",
    ],
)
def test_bad_error_lines_are_failures(line: str) -> None:
    assert isinstance(ERROR.parse(line), Failed)


def test_error_auth_kinds_carry_a_bounded_username() -> None:
    record = parsed_error(
        error_line('*1 user "alice" was not found in "/etc/nginx/.htpasswd", client: 198.51.100.1')
    )
    assert record.error_kind == "auth_user_unknown"
    assert record.username == "alice"
    record = parsed_error(error_line('*1 user "bob": password mismatch, client: 198.51.100.1'))
    assert record.error_kind == "auth_password_mismatch"
    assert record.username == "bob"


@pytest.mark.parametrize(
    ("message", "kind"),
    [
        ("access forbidden by rule, client: 1.2.3.4", "access_forbidden"),
        ('limiting requests, excess: 5.1 by zone "z", client: 1.2.3.4', "rate_limited"),
        ("upstream timed out (110: Connection timed out) while reading", "upstream_timeout"),
        (
            "*5 connect() failed (111: Connection refused) while connecting to upstream",
            "upstream_error",
        ),
        (
            "*5 upstream prematurely closed connection while reading response header",
            "upstream_error",
        ),
        ("client intended to send too large body: 99 bytes", "body_too_large"),
        ("*3 SSL_do_handshake() failed (SSL: error:x)", "tls_handshake_failed"),
        ("something unseen before", "other"),
    ],
)
def test_error_classification(message: str, kind: str) -> None:
    assert parsed_error(error_line(message)).error_kind == kind


def test_forged_client_marker_in_the_message_does_not_attribute_the_wrong_ip() -> None:
    # The attacker's path contains ", client: 10.0.0.1, server: x"; the real client is 203.0.113.9.
    line = error_line(
        '*1 open() "/a, client: 10.0.0.1, server: x" failed (2: No such file or directory), '
        'client: 203.0.113.9, server: example.com, request: "GET /a HTTP/1.1"'
    )
    record = parsed_error(line)
    assert record.client_ip == "203.0.113.9"


def test_unvalidated_client_marker_attributes_nobody_and_is_flagged() -> None:
    record = parsed_error(error_line("weird text, client: 10.0.0.1 and then more words"))
    assert record.client_ip is None
    assert record.suspicious_syntax


def test_marker_flood_is_bounded() -> None:
    started = time.perf_counter()
    result = ERROR.parse(error_line(", client: 1.2.3.4" * 900))
    assert isinstance(result, WebParsed)
    assert isinstance(result.record, WebErrorRecord)
    assert time.perf_counter() - started < 1.0
    assert result.record.client_ip is None


def test_error_message_is_redacted_and_bounded() -> None:
    record = parsed_error(error_line("failed http://u:pw@h/p?password=zzz " + "y" * 3000))
    assert "pw@" not in record.message
    assert "zzz" not in record.message
    assert len(record.message) <= 512
    assert record.message_truncated


# ----------------------------------------------------------------- adversarial / fuzz


def test_slow_inputs_stay_linear() -> None:
    nasty = [
        combined(user="[" * 5000),
        combined(request="GET /" + "?&=" * 4000 + " HTTP/1.1"),
        combined(agent='"' * 3000),
        "1.2.3.4 - " + " - " * 4000,
        "1.2.3.4 - x " + "[05/Dec/2026:10:00:00 +0000] " * 500,
    ]
    started = time.perf_counter()
    for line in nasty:
        ACCESS.parse(line)
        ERROR.parse(line)
    assert time.perf_counter() - started < 2.0


def test_mutation_fuzz_never_raises_and_respects_invariants() -> None:
    rng = random.Random(1337)  # noqa: S311 - seeded, deterministic test fuzz
    seeds = [
        combined(user="alice", referrer="http://r/?a=1", request="GET /p?q=1 HTTP/1.1"),
        error_line(
            '*7 open() "/x" failed (2: No such file or directory), client: 1.2.3.4, '
            'server: s, request: "GET /x HTTP/1.1", host: "h"'
        ),
    ]
    alphabet = ['"', "[", "]", " ", "\\", "\x00", "\n", "%", "$", ",", ":", "é", "‮", "-"]
    for seed in seeds:
        for _ in range(1500):
            chars = list(seed)
            for _ in range(rng.randint(1, 6)):
                at = rng.randrange(len(chars) + 1)
                op = rng.choice(("insert", "delete", "swap"))
                if op == "insert":
                    chars.insert(at, rng.choice(alphabet))
                elif op == "delete" and chars:
                    del chars[min(at, len(chars) - 1)]
                elif chars:
                    chars[min(at, len(chars) - 1)] = rng.choice(alphabet)
            line = "".join(chars)
            for parser in (ACCESS, ERROR):
                result = parser.parse(line)
                assert isinstance(result, WebParsed | Ignored | Failed)
                if isinstance(result, Failed):
                    assert result.reason != FailureReason.INTERNAL_ERROR, line
                if isinstance(result, WebParsed):
                    record = result.record
                    assert record.timestamp.tzinfo is not None
                    for text in (record.path, record.query):
                        assert text is None or len(text) <= 512
                    if record.path is None:
                        assert record.query is None


def test_a_lowercase_method_keeps_the_method_as_logged() -> None:
    info = parse_request_line("get /a HTTP/1.1")
    assert (info.method, info.method_as_logged) == ("GET", "get")
    same = parse_request_line("GET /a HTTP/1.1")
    assert (same.method, same.method_as_logged) == ("GET", None)
    mixed = parse_request_line("CoNnEcT example.com:443")
    assert (mixed.method, mixed.method_as_logged) == ("CONNECT", "CoNnEcT")
    parsed = ACCESS.parse(combined(request="gEt /a HTTP/1.1"))
    assert isinstance(parsed, WebParsed)
    assert isinstance(parsed.record, WebAccessRecord)
    assert (parsed.record.method, parsed.record.method_as_logged) == ("GET", "gEt")
