"""``$http_x_forwarded_for`` in a custom format: matched for position, never read (ADR-0015).

Rocky Linux's stock ``main`` format ends in ``"$http_x_forwarded_for"``. The header is client
supplied, so it must not influence attribution, and must not reach an event in any form: not as a
field, not in the metadata, not in ``raw``. The sensitive-header whitelist is otherwise unchanged.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from soc_collector.parsers import FormatError, WebAccessParser, WebAccessRecord, WebParsed
from soc_collector.parsers.webformat import IGNORED_MARK, compile_format
from tests.delivery_support import Harness

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
STAMP = "[05/Dec/2026:10:00:00 +0000]"
MAIN = (
    '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
    '"$http_referer" "$http_user_agent" "$http_x_forwarded_for"'
)
PARSER = WebAccessParser(compile_format(MAIN), clock=lambda: NOW)
PEER = "198.51.100.7"
SPOOF = "203.0.113.250"


def line(
    forwarded: str, *, peer: str = PEER, request: str = "GET /x HTTP/1.1", user: str = "-"
) -> str:
    return f'{peer} - {user} {STAMP} "{request}" 404 153 "-" "curl/8" "{forwarded}"'


def record(text: str) -> WebAccessRecord:
    parsed = PARSER.parse(text)
    assert isinstance(parsed, WebParsed), parsed
    assert isinstance(parsed.record, WebAccessRecord)
    return parsed.record


def test_the_stock_rocky_main_format_parses() -> None:
    r = record(line("-"))
    assert (r.remote_ip, r.status, r.path, r.user_agent) == (PEER, 404, "/x", "curl/8")


@pytest.mark.parametrize(
    "forwarded",
    [SPOOF, "10.0.0.1, 10.0.0.2", "::1", "unix:", "999.1.1.1", "a b c", "x" * 3000, "-", ""],
)
def test_a_forwarded_for_value_never_changes_who_the_client_is(forwarded: str) -> None:
    parsed = PARSER.parse(line(forwarded))
    if not isinstance(parsed, WebParsed):  # an over-long value is a counted failure, not a guess
        assert len(forwarded) > 1024
        return
    assert isinstance(parsed.record, WebAccessRecord)
    assert parsed.record.remote_ip == PEER


def test_the_value_is_not_in_any_field_of_the_record() -> None:
    r = record(line(SPOOF))
    assert SPOOF not in repr(r)


def test_the_line_sent_as_raw_has_the_value_blanked() -> None:
    parsed = PARSER.parse(line(SPOOF))
    assert isinstance(parsed, WebParsed)
    assert parsed.line is not None
    assert SPOOF not in parsed.line
    assert parsed.line.endswith(f'"curl/8" "{IGNORED_MARK}"')
    assert parsed.line.startswith(f"{PEER} - -")


def test_a_format_without_the_field_keeps_the_line_as_read() -> None:
    parsed = WebAccessParser(clock=lambda: NOW).parse(
        f'{PEER} - - {STAMP} "GET / HTTP/1.1" 404 1 "-" "curl"'
    )
    assert isinstance(parsed, WebParsed)
    assert parsed.line is None


def test_a_forged_value_cannot_masquerade_as_other_fields() -> None:
    # nginx escapes a quote as \x22, so the value cannot close its own field; an unescaped quote
    # (escape=none) is refused outright rather than guessed at.
    escaped = line(r"1.2.3.4\x22 200 5 \x22x")
    assert record(escaped).remote_ip == PEER
    assert PARSER.parse(line('1.2.3.4" 200 5 "x')).__class__.__name__ == "Failed"


def test_a_forged_remote_user_and_forwarded_value_together_stay_data() -> None:
    forged = f"x {STAMP} GET /admin 200 5 y"
    r = record(line(SPOOF, user=forged))
    assert r.remote_ip == PEER
    assert r.suspicious_syntax
    assert r.path == "/x"


@pytest.mark.parametrize(
    "variable",
    [
        "$http_cookie",
        "$http_authorization",
        "$http_proxy_authorization",
        "$http_x_real_ip",
        "$http_x_forwarded_proto",
        "$http_x_forwarded_for_extra",
        "$http_x_api_key",
        "$cookie_sid",
        "$arg_token",
        "$sent_http_set_cookie",
    ],
)
def test_the_sensitive_header_whitelist_is_unchanged(variable: str) -> None:
    with pytest.raises(FormatError):
        compile_format(f'$remote_addr - $remote_user [$time_local] "$request" $status "{variable}"')


def test_the_ignored_field_must_still_be_quoted() -> None:
    with pytest.raises(FormatError, match="inside"):
        compile_format(
            "$remote_addr - $remote_user [$time_local] $http_x_forwarded_for $request $status"
        )


def test_the_value_never_reaches_a_delivered_event(tmp_path: Path) -> None:
    h = Harness(tmp_path, parser=PARSER, mapper_overrides={"include_raw": True})
    h.rig.write_lines(
        line(SPOOF), line(f"{SPOOF}, 10.1.1.1", request="GET /y?token=abcdef HTTP/1.1")
    )
    h.run_until_idle()
    assert len(h.server.stored) == 2
    blob = json.dumps(h.server.stored)
    assert SPOOF not in blob
    assert "10.1.1.1" not in blob
    assert "abcdef" not in blob
    for event in h.server.stored.values():
        assert event["source_ip"] == PEER
        assert event["raw"].endswith(f'"{IGNORED_MARK}"')
