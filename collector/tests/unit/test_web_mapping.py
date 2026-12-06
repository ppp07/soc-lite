"""nginx records -> events: emission policy, auth paths, severities, host policy, fingerprints."""

from typing import Any

import pytest

from soc_collector.config import WebConfig
from soc_collector.mapping import Dropped, DropReason, EventMapper, Mapped
from tests.helpers import HOST_IP, NAME_RE, origin, settings, web_access, web_error


def mapper(web: WebConfig | None = None, **overrides: Any) -> EventMapper:
    return EventMapper(settings(web=web or WebConfig(), **overrides))


def event(
    record: Any, m: EventMapper | None = None, line: str = "x", offset: int = 0
) -> dict[str, Any]:
    result = (m or mapper()).map(record, line=line, origin=origin(offset))
    assert isinstance(result, Mapped), result
    return result.event


# ---------------------------------------------------------------- access: emission policy


@pytest.mark.parametrize("status", [200, 204, 301, 304])
def test_successful_requests_are_not_emitted_by_default_but_are_counted(status: int) -> None:
    result = mapper().map(web_access(status=status), line="x", origin=origin())
    assert result == Dropped(DropReason.BELOW_EMIT_THRESHOLD)


@pytest.mark.parametrize("status", [400, 401, 403, 404, 429, 499, 500, 502, 503])
def test_error_statuses_are_emitted_by_default(status: int) -> None:
    assert event(web_access(status=status))["metadata"]["status_code"] == status


def test_an_unparseable_request_is_emitted_even_with_a_non_error_status() -> None:
    record = web_access(status=200, method=None, path=None, malformed_request=True)
    out = event(record)
    assert out["metadata"]["malformed_request"] is True
    assert "method" not in out["metadata"]
    assert "path" not in out["metadata"]
    assert out["description"].endswith("unparseable request")


def test_emit_all_publishes_every_request() -> None:
    m = mapper(WebConfig(emit="all"))
    out = event(web_access(status=200), m)
    assert (out["outcome"], out["severity"]) == ("success", "info")


# ---------------------------------------------------------------- access: shape


@pytest.mark.parametrize(
    ("status", "outcome", "severity"),
    [
        (200, "success", "info"),
        (302, "success", "info"),
        (401, "failure", "low"),
        (403, "failure", "low"),
        (429, "failure", "low"),
        (400, "failure", "info"),
        (404, "failure", "info"),
        (418, "failure", "info"),
        (499, "unknown", "info"),
        (500, "failure", "low"),
        (503, "failure", "low"),
    ],
)
def test_outcome_and_severity_by_status(status: int, outcome: str, severity: str) -> None:
    out = event(web_access(status=status), mapper(WebConfig(emit="all")))
    assert (out["category"], out["action"], out["source_app"]) == ("web", "http_request", "nginx")
    assert (out["outcome"], out["severity"]) == (outcome, severity)


def test_access_event_fields_and_metadata() -> None:
    record = web_access(
        status=404,
        query="a=1",
        http_version="1.1",
        bytes_sent=12,
        user_agent="curl/8",
        referrer="https://r/",
        request_time=0.25,
        username="alice",
        host="example.org",
        path_truncated=True,
    )
    out = event(record)
    assert out["source_ip"] == "203.0.113.9"  # the client, never the host
    assert out["destination_ip"] == HOST_IP
    assert out["timestamp"] == "2026-12-03T18:39:00+00:00"
    assert out["metadata"] == {
        "status_code": 404,
        "method": "GET",
        "path": "/missing",
        "query": "a=1",
        "http_version": "1.1",
        "bytes": 12,
        "user_agent": "curl/8",
        "referrer": "https://r/",
        "request_time": 0.25,
        "username": "alice",
        "host": "example.org",
        "path_truncated": True,
    }
    assert out["description"] == "HTTP 404 GET /missing"


def test_ipv4_mapped_flag_is_preserved() -> None:
    out = event(web_access(remote_ip="192.0.2.9", ipv4_mapped=True))
    assert out["source_ip"] == "192.0.2.9"
    assert out["metadata"]["ipv4_mapped"] is True
    assert "ipv4_mapped" not in event(web_access())["metadata"]


def test_include_query_false_drops_only_the_query() -> None:
    out = event(web_access(query="a=1"), mapper(WebConfig(include_query=False)))
    assert "query" not in out["metadata"]
    assert out["metadata"]["path"] == "/missing"


def test_no_host_ip_leaves_no_destination_but_the_event_is_still_published() -> None:
    out = event(web_access(), mapper(host_ip=None))
    assert "destination_ip" not in out
    assert out["source_ip"] == "203.0.113.9"


# ---------------------------------------------------------------- auth paths


def login_mapper(**web: Any) -> EventMapper:
    return mapper(WebConfig(auth_paths=("/login", "/api/auth/*"), **web))


@pytest.mark.parametrize(
    ("path", "status", "login"),
    [
        ("/login", 401, True),
        ("/login", 403, True),
        ("/api/auth/token", 401, True),
        ("/api/auth/", 403, True),
        ("/api/auth", 401, False),  # the prefix needs the slash
        ("/login/", 401, False),  # exact means exact
        ("/Login", 401, False),
        ("/login", 404, False),
        ("/login", 429, False),
        ("/other", 401, False),
        ("/loginx", 401, False),
    ],
)
def test_auth_paths_map_failures_onto_the_authentication_rules(
    path: str, status: int, login: bool
) -> None:
    out = event(web_access(path=path, status=status, username="alice"), login_mapper())
    if login:
        assert (out["category"], out["action"], out["outcome"], out["severity"]) == (
            "authentication",
            "web_login",
            "failure",
            "low",
        )
        assert out["metadata"]["username"] == "alice"  # the key the auth rules read
        assert out["metadata"]["status_code"] == status
        assert out["source_app"] == "nginx"
    else:
        assert (out["category"], out["action"]) == ("web", "http_request")


def test_without_auth_paths_a_403_is_access_denied_never_authentication() -> None:
    out = event(web_access(path="/login", status=403))
    assert (out["category"], out["action"]) == ("web", "http_request")


def test_auth_failure_statuses_is_configurable() -> None:
    m = login_mapper(auth_failure_statuses=(401,))
    assert event(web_access(path="/login", status=403), m)["category"] == "web"
    assert event(web_access(path="/login", status=401), m)["category"] == "authentication"


def test_a_successful_login_response_is_never_an_authentication_event() -> None:
    m = login_mapper(emit="all")
    assert event(web_access(path="/login", status=200), m)["category"] == "web"


def test_an_unparseable_request_has_no_path_so_it_never_matches() -> None:
    record = web_access(status=401, method=None, path=None, malformed_request=True)
    assert event(record, login_mapper())["category"] == "web"


# ---------------------------------------------------------------- error log


@pytest.mark.parametrize(
    ("level", "emitted"),
    [("debug", False), ("info", False), ("notice", False), ("warn", True), ("error", True),
     ("crit", True), ("alert", True), ("emerg", True)],
)  # fmt: skip
def test_error_min_level_default_is_warn(level: str, emitted: bool) -> None:
    result = mapper().map(web_error(level=level), line="x", origin=origin())
    if emitted:
        assert isinstance(result, Mapped)
    else:
        assert result == Dropped(DropReason.BELOW_ERROR_LEVEL)


def test_error_min_level_is_configurable() -> None:
    m = mapper(WebConfig(error_min_level="debug"))
    assert isinstance(m.map(web_error(level="debug"), line="x", origin=origin()), Mapped)
    m = mapper(WebConfig(error_min_level="emerg"))
    assert isinstance(m.map(web_error(level="emerg"), line="x", origin=origin()), Mapped)
    assert isinstance(m.map(web_error(level="alert"), line="x", origin=origin()), Dropped)


@pytest.mark.parametrize(
    ("level", "severity"),
    [("emerg", "high"), ("alert", "high"), ("crit", "medium"), ("error", "low"), ("warn", "low")],
)
def test_error_severity(level: str, severity: str) -> None:
    assert event(web_error(level=level))["severity"] == severity


def test_error_with_a_client_is_a_web_event_about_that_client() -> None:
    out = event(
        web_error(
            client_ip="203.0.113.9",
            error_kind="file_not_found",
            method="GET",
            path="/x",
            host="h",
            server="s",
            connection_id=7,
        )
    )
    assert (out["category"], out["action"], out["outcome"]) == ("web", "nginx_error", "unknown")
    assert out["source_ip"] == "203.0.113.9"
    assert out["destination_ip"] == HOST_IP
    assert out["metadata"]["error_kind"] == "file_not_found"
    assert out["metadata"]["connection_id"] == 7
    assert "source_ip_is_host" not in out["metadata"]
    assert out["description"].startswith("nginx error:")


def test_error_without_a_client_is_a_system_event_about_this_host() -> None:
    out = event(web_error())
    assert out["category"] == "system"
    assert out["source_ip"] == HOST_IP
    assert out["metadata"]["source_ip_is_host"] is True
    assert "destination_ip" not in out


def test_error_without_a_client_and_without_host_ip_is_dropped_never_invented() -> None:
    result = mapper(host_ip=None).map(web_error(), line="x", origin=origin())
    assert result == Dropped(DropReason.UNPUBLISHABLE_NO_HOST_IP)


def test_a_below_level_error_is_reported_as_level_not_as_missing_host() -> None:
    result = mapper(host_ip=None).map(web_error(level="info"), line="x", origin=origin())
    assert result == Dropped(DropReason.BELOW_ERROR_LEVEL)


def test_the_error_username_is_metadata_not_authentication() -> None:
    out = event(web_error(client_ip="1.2.3.4", error_kind="auth_user_unknown", username="alice"))
    assert out["category"] == "web"
    assert out["metadata"]["username"] == "alice"


# ---------------------------------------------------------------- raw, fingerprints, names


def test_raw_is_absent_by_default_and_redacted_when_enabled() -> None:
    line = '1.2.3.4 - - [x] "GET /p?password=hunter2 HTTP/1.1" 404 0'
    assert "raw" not in event(web_access(), line=line)
    out = event(web_access(), mapper(include_raw=True), line=line)
    assert "hunter2" not in out["raw"]
    assert "password=***" in out["raw"]
    assert len(event(web_access(), mapper(include_raw=True), line="x" * 20000)["raw"]) == 8192


def test_fingerprints_follow_the_day12_scheme_for_every_source_kind() -> None:
    a = event(web_access(), offset=10)["fingerprint"]
    b = event(web_error(), offset=10)["fingerprint"]
    assert a == b == f"lc1:{settings().host_id}:{'a' * 32}:10"  # one line, one identity
    assert event(web_access(), offset=11)["fingerprint"] != a
    assert len(a) <= 128


def test_names_match_the_backends_patterns() -> None:
    for out in (event(web_access()), event(web_error(client_ip="1.2.3.4"))):
        assert NAME_RE.fullmatch(out["action"])
        assert NAME_RE.fullmatch(out["source_app"])


def test_long_description_is_bounded() -> None:
    out = event(web_access(path="/" + "a" * 511), mapper(WebConfig(emit="all")))
    assert len(out["description"]) <= 1000
    out = event(web_error(message="m" * 5000))
    assert len(out["description"]) <= 1000
