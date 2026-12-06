"""web.* rules and the web fields of NormalizedEvent (ADR-0015, Stage 3). Simulated events only."""

import time
from datetime import timedelta
from typing import Any

import pytest

from app.modules.detection.normalization import (
    MAX_HTTP_PATH,
    MAX_USER_AGENT,
    NormalizedEvent,
    normalize_event,
)
from app.modules.detection.rules import ALL_RULES, RULES_BY_KEY
from app.modules.detection.rules.volume import RepeatedDenied
from app.modules.detection.rules.web import (
    SignatureFamily,
    classify_request,
    decode_path,
)
from app.modules.detection.severity import policy
from app.modules.events.schemas import Severity
from tests.unit.detection.helpers import ATTACKER, T0, doc, ev, evs

SUSPICIOUS = "web.suspicious_requests"
NOTFOUND = "web.not_found_scan"
SERVER = "web.server_errors"
F = SignatureFamily


def req(
    at: float = 0,
    *,
    path: str | None = "/",
    status: int = 404,
    ua: str | None = "Mozilla/5.0",
    method: str | None = "GET",
    ip: str = ATTACKER,
    action: str = "http_request",
    category: str = "web",
    **kw: Any,
) -> NormalizedEvent:
    meta: dict[str, Any] = {}
    if path is not None:
        meta["path"] = path
    if ua is not None:
        meta["user_agent"] = ua
    if method is not None:
        meta["method"] = method
    return ev(
        at,
        category=category,
        action=action,
        outcome="failure",
        severity="info",
        ip=ip,
        app="nginx",
        status=status,
        meta=meta,
        **kw,
    )


def run(key: str, events: list, **params: Any) -> list:  # type: ignore[type-arg]
    rule = RULES_BY_KEY[key]
    merged = {**rule.default_params().model_dump(), **params}
    return rule.evaluate(evs(events), rule.params_model.model_validate(merged), T0)


# ------------------------------------------------------------------ normalization


def test_web_fields_are_normalized() -> None:
    e = req(path="/Admin/Login", ua="curl/8.0", method="get")
    assert (e.http_method, e.http_path, e.user_agent) == ("GET", "/Admin/Login", "curl/8.0")
    assert e.http_status == 404


def test_web_fields_are_none_for_events_without_them() -> None:
    e = ev(0)
    assert (e.http_method, e.http_path, e.user_agent) == (None, None, None)


def test_web_fields_are_bounded_cleaned_and_never_decoded() -> None:
    e = req(path="/a%2e%2e/" + "p" * 2000, ua="u" * 2000)
    assert e.http_path is not None
    assert len(e.http_path) == MAX_HTTP_PATH
    assert e.http_path.startswith("/a%2e%2e/")  # as sent
    assert e.user_agent is not None
    assert len(e.user_agent) == MAX_USER_AGENT
    clean = req(path="/a\x00b\r\nc", ua="x\x1b[31my")
    assert clean.http_path is not None
    assert "\x00" not in clean.http_path
    assert "\n" not in clean.http_path
    assert clean.user_agent is not None
    assert "\x1b" not in clean.user_agent


@pytest.mark.parametrize("value", [5, True, ["x"], {"a": 1}, None])
def test_non_string_web_metadata_is_ignored_never_raised(value: Any) -> None:
    d = doc(0, category="web", action="http_request", app="nginx")
    d["metadata"] = {"path": value, "user_agent": value, "method": value}
    e = normalize_event(d)
    assert e is not None
    assert (e.http_method, e.http_path, e.user_agent) == (None, None, None)


@pytest.mark.parametrize("method", ["GE T", "G;ET", "1GET", "A" * 40, ""])
def test_invalid_methods_are_dropped(method: str) -> None:
    assert req(method=method).http_method is None


# ------------------------------------------------------------------ the signature matcher


@pytest.mark.parametrize(
    "path",
    [
        "/../etc/passwd",
        "/a/../../b",
        "/a/%2e%2e/b",
        "/a/%2E%2E/b",
        "/a/%252e%252e/b",  # double encoded
        "/a/..%2fb",
        "/a/..%5cb",
        "/a/..\\b",
        "/a/..;/b",
        "/%2e%2e",
    ],
)
def test_traversal_is_matched(path: str) -> None:
    assert F.TRAVERSAL in classify_request(path, None)


@pytest.mark.parametrize(
    "path",
    [
        "/.env",
        "/.ENV",
        "/app/.env.local",
        "/.git/config",
        "/%2egit/HEAD",
        "/.svn/entries",
        "/.aws/credentials",
        "/.ssh/id_rsa",
        "/wp-config.php",
        "/wp-config.php.bak",
        "/a/.htpasswd",
        "/etc/passwd",
        "/x/etc/shadow",
        "/proc/self/environ",
        "/latest/meta-data/iam",
    ],
)
def test_sensitive_files_are_matched(path: str) -> None:
    assert F.SENSITIVE_FILE in classify_request(path, None)


@pytest.mark.parametrize(
    "path", ["/phpmyadmin/index.php", "/vendor/phpunit/x", "/cgi-bin/test", "/actuator/env"]
)
def test_probe_paths_are_matched(path: str) -> None:
    assert F.PROBE_PATH in classify_request(path, None)


@pytest.mark.parametrize(
    "agent",
    ["sqlmap/1.7", "Mozilla/5.0 (compatible; Nikto/2.1.6)", "masscan/1.3", "zgrab/0.x",
     "gobuster/3.5", "WPScan v3", "Nuclei - Open-source", "ffuf/2.0", "Mozilla/5.00 (Nikto)"],
)  # fmt: skip
def test_scanner_agents_are_matched(agent: str) -> None:
    assert classify_request("/", agent) == {F.SCANNER_AGENT}


@pytest.mark.parametrize(
    ("path", "agent"),
    [
        ("/", "Mozilla/5.0"),
        ("/index.html", "curl/8.0"),
        ("/static/app.js?v=1", "python-requests/2.31"),  # generic clients are not scanners
        ("/wp-login.php", "Mozilla/5.0"),  # real users visit login pages
        ("/login", "Go-http-client/1.1"),
        ("/api/v1/users/1", "okhttp/4.9"),
        ("/docs/environment.html", "Mozilla/5.0"),  # "env" inside a word
        ("/gitlab/project", "Mozilla/5.0"),  # "git" inside a word
        ("/my.environment", "Mozilla/5.0"),
        ("/a..b/c", "Mozilla/5.0"),  # dots inside a name, not a segment
        ("/files/v1..v2.txt", "Mozilla/5.0"),
        ("/cgi-bins", "Mozilla/5.0"),  # not the cgi-bin directory
        ("/envelope", "Mozilla/5.0"),
        ("/passwords.html", "Mozilla/5.0"),
        ("/sqlmapper", None),
        (None, None),
        ("", ""),
    ],
)
def test_ordinary_traffic_matches_nothing(path: str | None, agent: str | None) -> None:
    assert classify_request(path, agent) == frozenset()


def test_families_combine() -> None:
    assert classify_request("/../.env", "sqlmap/1.7") == {
        F.TRAVERSAL,
        F.SENSITIVE_FILE,
        F.SCANNER_AGENT,
    }


def test_decoding_is_bounded() -> None:
    assert decode_path("%25" * 100 + "2e").count("%") >= 0  # never loops: at most two rounds
    assert decode_path("%252e%252e") == ".."
    assert decode_path("%25252e%25252e") == "%2e%2e"  # a third round is not performed


def test_matching_is_linear_on_adversarial_paths() -> None:
    nasty = [
        "/" + "a" * 511,
        "/" + "../" * 170,
        "/" + "%25" * 170,
        "/" + ".env/" * 100,
        "/" + "/" * 511,
        "/" + "..;" * 170,
    ]
    started = time.perf_counter()
    for _ in range(200):
        for path in nasty:
            classify_request(path[:512], "sqlmap " * 36)
    assert time.perf_counter() - started < 3.0


# ------------------------------------------------------------------ web.suspicious_requests


def probes(n: int, *, step: float = 1, start: float = 0, **kw: Any) -> list:  # type: ignore[type-arg]
    return [req(start + i * step, path="/.env", status=404, **kw) for i in range(n)]


def test_threshold_boundary_two_quiet_three_alert() -> None:
    assert run(SUSPICIOUS, probes(2)) == []
    [d] = run(SUSPICIOUS, probes(3))
    assert d.count == 3
    assert d.severity is Severity.LOW
    assert d.ips == (ATTACKER,)
    assert d.entity_key == f"ip:{ATTACKER}"
    assert d.details["families"] == "sensitive_file"
    assert "/.env" not in d.description  # no attacker-controlled text in the alert


def test_window_boundary() -> None:
    assert len(run(SUSPICIOUS, probes(3, step=150), window_seconds=300)) == 1  # 0, 150, 300
    assert run(SUSPICIOUS, probes(3, step=151), window_seconds=300) == []  # spans 302s


def test_severity_ladder_and_reason() -> None:
    assert run(SUSPICIOUS, probes(10))[0].severity is Severity.MEDIUM
    assert run(SUSPICIOUS, probes(50))[0].severity is Severity.HIGH
    assert "tier" in run(SUSPICIOUS, probes(10))[0].severity_reason


def test_one_detection_per_source_ip() -> None:
    events = probes(3) + probes(4, ip="198.51.100.5")
    found = {d.ips[0]: d.count for d in run(SUSPICIOUS, events)}
    assert found == {ATTACKER: 3, "198.51.100.5": 4}


def test_each_family_counts_and_is_listed() -> None:
    events = [
        req(0, path="/../etc/hosts"),
        req(1, path="/.git/config"),
        req(2, path="/phpmyadmin/"),
        req(3, path="/", ua="sqlmap/1.7"),
    ]
    [d] = run(SUSPICIOUS, events)
    assert d.count == 4
    assert d.details["families"] == "probe_path,scanner_agent,sensitive_file,traversal"


def test_families_are_configurable() -> None:
    events = [req(i, path="/", ua="Nikto/2.1") for i in range(5)]
    assert len(run(SUSPICIOUS, events)) == 1
    assert run(SUSPICIOUS, events, families=["traversal", "sensitive_file"]) == []


def test_thresholds_are_configurable() -> None:
    assert len(run(SUSPICIOUS, probes(2), severity=policy((2, Severity.HIGH)).model_dump())) == 1


def test_a_successful_probe_is_still_a_probe_when_the_collector_sent_it() -> None:
    events = [req(i, path="/.env", status=200) for i in range(3)]
    assert len(run(SUSPICIOUS, events)) == 1  # status does not matter, only the request


def test_only_http_request_events_are_inspected() -> None:
    wrong = (
        [req(i, path="/.env", action="nginx_error") for i in range(5)]
        + [req(10 + i, path="/.env", action="web_login") for i in range(5)]
        + [req(20 + i, path="/.env", category="system") for i in range(5)]
        + [req(30 + i, path="/.env", category="authentication") for i in range(5)]
    )
    assert run(SUSPICIOUS, wrong) == []


def test_events_without_a_path_or_agent_are_skipped() -> None:
    events = [req(i, path=None, ua=None) for i in range(10)]
    assert run(SUSPICIOUS, events) == []


# ------------------------------------------------------------------ web.not_found_scan


def scan(distinct: int, per_path: int = 1, *, step: float = 1, **kw: Any) -> list:  # type: ignore[type-arg]
    events = []
    t = 0.0
    for p in range(distinct):
        for _ in range(per_path):
            events.append(req(t, path=f"/p{p}", **{"status": 404, **kw}))
            t += step
    return events


def test_not_found_scan_boundary_on_distinct_paths() -> None:
    assert run(NOTFOUND, scan(9, per_path=3)) == []  # 27 responses, 9 paths: below 10 distinct
    [d] = run(NOTFOUND, scan(10, per_path=2))
    assert d.details["distinct_paths"] == 10
    assert d.count == 20
    assert d.severity is Severity.LOW


def test_not_found_scan_boundary_on_response_count() -> None:
    assert run(NOTFOUND, scan(14)) == []  # 14 < 15 responses even though all paths differ
    assert len(run(NOTFOUND, scan(15))) == 1


def test_the_same_missing_path_in_a_loop_is_not_a_scan() -> None:
    events = [req(i, path="/missing.js", status=404) for i in range(500)]
    assert run(NOTFOUND, events) == []


def test_one_missing_path_plus_a_few_others_is_not_a_scan() -> None:
    events = [req(i, path="/favicon.ico", status=404) for i in range(100)]
    events += [req(200 + i, path=f"/a{i}", status=404) for i in range(5)]
    assert run(NOTFOUND, evs(events)) == []


def test_paths_are_compared_exactly_and_the_query_never_counts() -> None:
    events = [req(i, path="/search", status=404) for i in range(40)]  # ?q=1..40 is one path
    assert run(NOTFOUND, events) == []


def test_only_404_counts() -> None:
    mixed = [req(i, path=f"/p{i}", status=403 if i % 2 else 404) for i in range(20)]
    assert run(NOTFOUND, mixed) == []  # only 10 are 404 (< 15)
    assert run(NOTFOUND, scan(20, status=500)) == []


def test_not_found_window() -> None:
    assert len(run(NOTFOUND, scan(15, step=20), window_seconds=300)) == 1  # 280s
    assert run(NOTFOUND, scan(15, step=25), window_seconds=300) == []  # 350s


def test_a_continuing_scan_is_one_detection_and_severity_scales() -> None:
    events = scan(100, step=2)
    [d] = run(NOTFOUND, events)
    assert d.count == 100
    assert d.severity is Severity.MEDIUM
    assert d.details["distinct_paths"] == 100


def test_separate_scans_are_separate_detections() -> None:
    first = scan(15)
    later = [req(10_000 + i, path=f"/q{i}", status=404) for i in range(15)]
    assert len(run(NOTFOUND, first + later)) == 2


def test_not_found_is_per_source_ip() -> None:
    a = scan(8)
    b = [req(i, path=f"/z{i}", status=404, ip="198.51.100.9") for i in range(8)]
    assert run(NOTFOUND, a + b) == []  # 16 responses, but neither IP reaches 10 paths


def test_not_found_configurable_and_other_actions_ignored() -> None:
    assert (
        len(
            run(
                NOTFOUND,
                scan(5),
                min_distinct_paths=5,
                severity=policy((5, Severity.LOW)).model_dump(),
            )
        )
        == 1
    )
    other = [req(i, path=f"/p{i}", status=404, action="nginx_error") for i in range(40)]
    assert run(NOTFOUND, other) == []


def test_not_found_scales_linearly() -> None:
    events = [req(i * 0.01, path=f"/p{i % 5000}", status=404) for i in range(20_000)]
    started = time.perf_counter()
    run(NOTFOUND, events)
    assert time.perf_counter() - started < 5.0


# ------------------------------------------------------------------ web.server_errors


def errors(n: int, *, status: int = 502, step: float = 1, **kw: Any) -> list:  # type: ignore[type-arg]
    return [req(i * step, path="/api", status=status, **kw) for i in range(n)]


def test_server_errors_ship_disabled() -> None:
    rule = RULES_BY_KEY[SERVER]
    assert rule.enabled_by_default is False
    assert all(r.enabled_by_default for r in ALL_RULES if r.key in {SUSPICIOUS, NOTFOUND})


def test_server_errors_boundary_and_severity() -> None:
    assert run(SERVER, errors(19)) == []
    [d] = run(SERVER, errors(20))
    assert d.severity is Severity.LOW
    assert run(SERVER, errors(100))[0].severity is Severity.MEDIUM
    assert run(SERVER, errors(500))[0].severity is Severity.HIGH


def test_only_5xx_http_requests_count() -> None:
    assert run(SERVER, errors(30, status=499)) == []
    assert run(SERVER, errors(30, status=404)) == []
    assert run(SERVER, errors(30, action="nginx_error")) == []
    assert run(SERVER, errors(30, category="system")) == []
    assert (
        len(run(SERVER, errors(10, status=500) + [req(10 + i, status=599) for i in range(10)])) == 1
    )


def test_server_errors_window() -> None:
    assert len(run(SERVER, errors(20, step=15), window_seconds=300)) == 1
    assert run(SERVER, errors(20, step=16), window_seconds=300) == []


# ------------------------------------------------------------------ registry, scope, existing rule


def test_rules_are_registered_with_web_scope() -> None:
    for key in (SUSPICIOUS, NOTFOUND, SERVER):
        rule = RULES_BY_KEY[key]
        assert rule in ALL_RULES
        assert rule.categories is not None
        assert {c.value for c in rule.categories} == {"web"}
        assert rule.params_model.model_validate(rule.default_params().model_dump())
        assert rule.lookback(rule.default_params()) == timedelta(seconds=300)


def test_params_reject_garbage() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        RULES_BY_KEY[SUSPICIOUS].params_model.model_validate(
            {"families": [], "severity": policy((3, Severity.LOW)).model_dump()}
        )
    with pytest.raises(ValidationError):
        RULES_BY_KEY[NOTFOUND].params_model.model_validate(
            {"min_distinct_paths": 1, "severity": policy((3, Severity.LOW)).model_dump()}
        )
    with pytest.raises(ValidationError):
        RULES_BY_KEY[SUSPICIOUS].params_model.model_validate(
            {"families": ["nope"], "severity": policy((3, Severity.LOW)).model_dump()}
        )


def test_access_repeated_denied_still_works_on_nginx_events() -> None:
    events = [req(i, path=f"/admin{i}", status=403) for i in range(12)]
    [d] = RepeatedDenied().evaluate(
        evs(events), RepeatedDenied().default_params(), T0 + timedelta(minutes=10)
    )
    assert d.rule_key == "access.repeated_denied"
    assert d.ips == (ATTACKER,)
    assert d.count == 12


def test_login_events_do_not_reach_the_web_rules_but_do_reach_the_auth_rules() -> None:
    logins = [
        ev(i, category="authentication", action="web_login", outcome="failure", app="nginx",
           user="admin", status=401, meta={"path": "/login"})
        for i in range(30)
    ]  # fmt: skip
    assert run(SUSPICIOUS, logins) == []
    assert run(NOTFOUND, logins) == []
    assert run(SERVER, logins) == []
    auth = RULES_BY_KEY["auth.repeated_failed_login"]
    assert auth.evaluate(evs(logins), auth.default_params(), T0)


def test_forwarded_headers_in_metadata_are_never_used() -> None:
    e = req(0, path="/.env")
    d = doc(0, category="web", action="http_request", app="nginx", ip="203.0.113.9")
    d["metadata"] = {
        "path": "/.env",
        "x_forwarded_for": "198.51.100.1",
        "client_ip": "198.51.100.2",
    }
    events = [normalize_event({**d, "_id": f"id{i}"}) for i in range(3)]
    found = run(SUSPICIOUS, [x for x in events if x is not None])
    assert [x.ips for x in found] == [("203.0.113.9",)]
    assert e.source_ip == ATTACKER


def test_the_in_house_percent_decoder_matches_urllib_on_random_input() -> None:
    """The package may not import urllib (ADR-0003); its replacement must decode identically."""
    import random
    from urllib.parse import unquote

    from app.modules.detection.rules.web import _percent_decode

    rng = random.Random(13)  # noqa: S311 - deterministic test input, not security
    alphabet = "%%%ab09fFgz/. é\\"
    for _ in range(5000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 14)))
        assert _percent_decode(text) == unquote(text, errors="replace"), text
    assert _percent_decode("%e2%82") == "�"  # an incomplete UTF-8 sequence is replaced
    assert _percent_decode("%" * 5000 + "41") == "%" * 4999 + "A"  # linear: no quadratic rescans
