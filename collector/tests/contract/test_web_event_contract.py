"""nginx events against the REAL backend: EventIn validation, normaliser and existing rules."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from soc_collector.config import WebConfig
from soc_collector.mapping import SOURCE_APPS, EventMapper, LineOrigin, Mapped
from soc_collector.parsers import WebAccessParser, WebErrorParser, WebParsed
from tests.helpers import HOST_IP, settings
from tests.unit.test_web_parsers import combined, error_line

GEN = "d" * 32
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
T0 = datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
ACCESS = WebAccessParser(clock=lambda: NOW)
ERROR = WebErrorParser(UTC, clock=lambda: NOW)


def stamp(seconds: int) -> str:
    return (T0 + timedelta(seconds=seconds)).strftime("[%d/%b/%Y:%H:%M:%S +0000]")


def access_events(
    lines: list[str], web: WebConfig | None = None, **overrides: Any
) -> list[dict[str, Any]]:
    mapper = EventMapper(settings(web=web or WebConfig(), **overrides))
    events: list[dict[str, Any]] = []
    offset = 0
    for line in lines:
        result = ACCESS.parse(line)
        if isinstance(result, WebParsed):
            mapped = mapper.map(result.record, line=line, origin=LineOrigin(GEN, offset))
            if isinstance(mapped, Mapped):
                events.append(mapped.event)
        offset += len(line.encode()) + 1
    return events


def documents(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    fields = ("category", "action", "outcome", "severity", "source_ip", "destination_ip")
    return [
        {
            "_id": f"e{i}",
            "timestamp": datetime.fromisoformat(e["timestamp"]),
            "source_app": e["source_app"],
            "metadata": e["metadata"],
            **{k: e.get(k) for k in fields},
        }
        for i, e in enumerate(events)
    ]


def detect(backend: Any, events: list[dict[str, Any]]) -> dict[str, list[Any]]:
    normalized, skipped = backend.normalization.normalize_events(documents(events))
    assert skipped == 0, "the backend normaliser rejected an nginx event"
    found: dict[str, list[Any]] = {}
    for rule in backend.rules.ALL_RULES:
        scoped = [e for e in normalized if rule.categories is None or e.category in rule.categories]
        detections = rule.evaluate(scoped, rule.default_params(), NOW)
        if detections:
            found[rule.key] = detections
    return found


# ---------------------------------------------------------------- the contract itself


def test_backend_knows_the_web_category_and_the_collector_app_name(backend: Any) -> None:
    assert "web" in {c.value for c in backend.schemas.Category}
    assert {"high", "medium", "low", "info"} <= {s.value for s in backend.schemas.Severity}
    assert "nginx" in SOURCE_APPS


def every_kind_of_line() -> list[tuple[str, str]]:
    """(source kind, line): the whole range the two parsers can turn into an event."""
    long_path = "GET /" + "a" * 3000 + " HTTP/1.1"
    return [
        ("access", combined(status="404")),
        ("access", combined(status="403", user="alice")),
        ("access", combined(status="500", request="POST /api?token=abc&q=1 HTTP/2.0")),
        ("access", combined(status="499", size="-")),
        ("access", combined(status="400", request="-")),
        ("access", combined(status="404", request=long_path, agent="A" * 5000)),
        ("access", combined(status="404", ip="::ffff:192.0.2.9")),
        ("access", combined(status="404", ip="2001:db8::5", referrer="http://u:p@r/?sid=1")),
        ("access", combined(status="404", user='x [05/Dec/2026:00:00:00 +0000] "GET /a" y')),
        ("access", combined(status="404", request="GET /a/../%2e%2e/etc/passwd HTTP/1.1")),
        ("error", error_line('*1 open() "/x" failed (2: No such file or directory)')),
        (
            "error",
            error_line(
                '*1 user "al" was not found in "/etc/.htpasswd", client: 198.51.100.1, '
                'server: s, request: "GET /admin HTTP/1.1", host: "h"'
            ),
        ),
        ("error", error_line("*1 something, client: 1.2.3.4 forged", level="crit")),
        ("error", error_line("x" * 3000, level="emerg")),
        ("error", error_line("worker started", level="warn")),
    ]


@pytest.mark.parametrize("include_raw", [False, True])
@pytest.mark.parametrize("host_ip", [HOST_IP, None])
@pytest.mark.parametrize("web", [WebConfig(), WebConfig(emit="all", include_query=False)])
def test_every_generated_event_passes_the_real_event_in_validation(
    backend: Any, include_raw: bool, host_ip: str | None, web: WebConfig
) -> None:
    mapper = EventMapper(settings(include_raw=include_raw, host_ip=host_ip, web=web))
    published = 0
    for index, (kind, line) in enumerate(every_kind_of_line()):
        parser = ACCESS if kind == "access" else ERROR
        result = parser.parse(line)
        assert isinstance(result, WebParsed), (kind, result)
        mapped = mapper.map(result.record, line=line, origin=LineOrigin(GEN, index * 100))
        if not isinstance(mapped, Mapped):
            continue
        published += 1
        payload = mapped.event
        event = backend.schemas.EventIn.model_validate(payload)
        assert event.timestamp.utcoffset() == timedelta(0)
        assert event.fingerprint == payload["fingerprint"]
        assert event.source_app == "nginx"
        assert str(event.source_ip) == payload["source_ip"]
        assert (event.raw is not None) == include_raw
        assert len(event.description) <= 1000
    assert published >= 10


def test_extreme_field_lengths_survive_the_backends_limits(backend: Any) -> None:
    mapper = EventMapper(settings(include_raw=True, web=WebConfig(emit="all")))
    line = combined(
        status="404",
        request="GET /" + "p" * 3000 + "?" + "q=" + "z" * 3000 + " HTTP/1.1",
        agent="u" * 3000,
        referrer="http://r/?" + "k=" + "v" * 3000,
        user="n" * 500,
    )
    result = ACCESS.parse(line)
    assert isinstance(result, WebParsed)
    mapped = mapper.map(result.record, line=line, origin=LineOrigin(GEN, 0))
    assert isinstance(mapped, Mapped)
    event = backend.schemas.EventIn.model_validate(mapped.event)
    meta = event.metadata
    assert len(meta["path"]) <= 512
    assert len(meta["query"]) <= 512
    assert len(meta["user_agent"]) <= 256
    assert len(meta["referrer"]) <= 256
    assert len(meta["username"]) <= 64
    assert len(event.raw or "") <= backend.schemas.MAX_RAW
    assert len(meta) <= backend.schemas.MAX_META_KEYS


def test_secrets_never_reach_the_validated_event(backend: Any) -> None:
    mapper = EventMapper(settings(include_raw=True))
    line = combined(
        status="404",
        request="GET /cb?access_token=SECRETVALUE&ok=1 HTTP/1.1",
        referrer="https://user:PASSWORDX@r/p?password=hunter2",
    )
    result = ACCESS.parse(line)
    assert isinstance(result, WebParsed)
    mapped = mapper.map(result.record, line=line, origin=LineOrigin(GEN, 0))
    assert isinstance(mapped, Mapped)
    event = backend.schemas.EventIn.model_validate(mapped.event)
    dumped = event.model_dump_json()
    for secret in ("SECRETVALUE", "PASSWORDX", "hunter2"):
        assert secret not in dumped


def test_the_backend_dedup_pattern_accepts_every_fingerprint(backend: Any) -> None:
    for event in access_events([combined(status="404")] * 3):
        backend.schemas.EventIn.model_validate(event)
    prints = {e["fingerprint"] for e in access_events([combined(status="404")] * 50)}
    assert len(prints) == 50  # identical lines, distinct physical positions


# ---------------------------------------------------------------- existing detection rules


def test_repeated_403s_reach_the_existing_denied_access_rule(backend: Any) -> None:
    attacker = "203.0.113.77"
    lines = [
        combined(ip=attacker, status="403", request=f"GET /admin{i} HTTP/1.1", stamp=stamp(i))
        for i in range(30)
    ]
    found = detect(backend, access_events(lines))
    assert "access.repeated_denied" in found
    assert all(d.ips == (attacker,) for d in found["access.repeated_denied"])
    assert not {"auth.repeated_failed_login", "auth.brute_force"} & set(found)


def test_login_path_failures_reach_the_authentication_rules(backend: Any) -> None:
    attacker = "203.0.113.78"
    web = WebConfig(auth_paths=("/login",))
    lines = [
        combined(
            ip=attacker, status="401", user="admin", request="POST /login HTTP/1.1", stamp=stamp(i)
        )
        for i in range(30)
    ]
    events = access_events(lines, web)
    assert {e["category"] for e in events} == {"authentication"}
    found = detect(backend, events)
    assert "auth.repeated_failed_login" in found
    assert found["auth.repeated_failed_login"][0].ips == (attacker,)
    assert found["auth.repeated_failed_login"][0].users == ("admin",)


def test_login_failures_are_invisible_to_the_authentication_rules_without_auth_paths(
    backend: Any,
) -> None:
    lines = [
        combined(ip="203.0.113.79", status="401", request="POST /login HTTP/1.1", stamp=stamp(i))
        for i in range(30)
    ]
    found = detect(backend, access_events(lines))
    assert not {"auth.repeated_failed_login", "auth.brute_force"} & set(found)


def test_web_error_events_normalize_and_never_count_as_requests(backend: Any) -> None:
    line = error_line(
        '*1 open() "/x" failed (2: No such file or directory), client: 198.51.100.1, '
        'server: s, request: "GET /x HTTP/1.1"'
    )
    result = ERROR.parse(line)
    assert isinstance(result, WebParsed)
    mapped = EventMapper(settings()).map(result.record, line=line, origin=LineOrigin(GEN, 0))
    assert isinstance(mapped, Mapped)
    normalized, skipped = backend.normalization.normalize_events(documents([mapped.event]))
    assert skipped == 0
    assert normalized[0].action == "nginx_error"
    assert normalized[0].category == "web"


# ---------------------------------------------------------------- the web rules (Stage 3)


def lines_for(
    path: str | Callable[[int], str], n: int, *, status: str = "404", ip: str = "203.0.113.90"
) -> list[str]:
    return [
        combined(ip=ip, status=status, request=f"GET {path(i) if callable(path) else path} HTTP/1.1", stamp=stamp(i))
        for i in range(n)
    ]  # fmt: skip


def test_probes_collected_from_nginx_trigger_web_suspicious_requests(backend: Any) -> None:
    found = detect(backend, access_events(lines_for("/.env", 6)))
    [d] = found["web.suspicious_requests"]
    assert d.ips == ("203.0.113.90",)
    assert d.count == 6
    assert d.details["families"] == "sensitive_file"
    assert "web.not_found_scan" not in found  # one path, however often it is requested


def test_encoded_traversal_and_scanner_agents_collected_from_nginx_are_matched(
    backend: Any,
) -> None:
    ip = "203.0.113.91"
    lines = [
        combined(ip=ip, status="404", stamp=stamp(0), request="GET /a/%2e%2e/%2e%2e/etc/passwd HTTP/1.1"),
        combined(ip=ip, status="404", stamp=stamp(1), request="GET /x/%252e%252e/y HTTP/1.1"),
        combined(ip=ip, status="404", stamp=stamp(2), agent="sqlmap/1.7.2#stable"),
    ]  # fmt: skip
    [d] = detect(backend, access_events(lines))["web.suspicious_requests"]
    assert d.details["families"] == "scanner_agent,sensitive_file,traversal"


def test_a_directory_scan_collected_from_nginx_triggers_web_not_found_scan(backend: Any) -> None:
    lines = lines_for(lambda i: f"/admin{i}.php", 20)
    found = detect(backend, access_events(lines))
    [d] = found["web.not_found_scan"]
    assert (d.count, d.details["distinct_paths"]) == (20, 20)
    assert d.ips == ("203.0.113.90",)


def test_5xx_bursts_reach_the_server_error_rule(backend: Any) -> None:
    found = detect(backend, access_events(lines_for("/api", 25, status="502")))
    assert [d.count for d in found["web.server_errors"]] == [25]
    assert backend.rules.RULES_BY_KEY["web.server_errors"].enabled_by_default is False


def test_default_emit_policy_means_successful_probes_are_invisible_and_emit_all_fixes_it(
    backend: Any,
) -> None:
    lines = lines_for("/.env", 6, status="200")
    assert access_events(lines) == []  # documented limitation of emit = "errors"
    found = detect(backend, access_events(lines, WebConfig(emit="all")))
    assert found["web.suspicious_requests"][0].count == 6


def test_the_same_requests_logged_by_nginx_in_the_error_log_are_not_double_counted(
    backend: Any,
) -> None:
    errors = [
        error_line(
            '*1 open() "/var/www/.env" failed (2: No such file or directory), client: '
            '203.0.113.90, server: s, request: "GET /.env HTTP/1.1"',
            stamp=f"2026/12/05 10:00:{i:02d}",
        )
        for i in range(10)
    ]
    events: list[dict[str, Any]] = []
    mapper = EventMapper(settings())
    for index, line in enumerate(errors):
        result = ERROR.parse(line)
        assert isinstance(result, WebParsed)
        mapped = mapper.map(result.record, line=line, origin=LineOrigin(GEN, index * 400))
        assert isinstance(mapped, Mapped)
        events.append(mapped.event)
    assert not {"web.suspicious_requests", "web.not_found_scan", "web.server_errors"} & set(
        detect(backend, events)
    )


def test_nothing_attacker_chosen_reaches_the_alert_text(backend: Any) -> None:
    found = detect(
        backend,
        access_events(lines_for("/.env?token=SECRETVALUE", 6), WebConfig()),
    )
    [d] = found["web.suspicious_requests"]
    assert "SECRETVALUE" not in d.description + d.title + str(d.details)
    assert ".env" not in d.description
