"""Day 13: genuine nginx (Ubuntu 24.04 and Rocky Linux 9) -> collector -> real backend.

Run with ``SOC_LAB_LABEL_VALUE=collector-day13 pytest -m lab tests/lab/test_80_nginx.py``. Traffic is
real HTTP from lab containers; the ground truth is what the client sent and observed. It is
compared with the actual log lines nginx wrote, the records the parsers produce from them, and the
events the backend stored. Measured facts are written with ``observe`` for the lab report.
"""

import json
import os
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from soc_collector.parsers.base import Failed
from soc_collector.parsers.web_access import WebAccessParser
from soc_collector.parsers.web_base import WebAccessRecord, WebErrorRecord, WebParsed, level_rank
from soc_collector.parsers.web_error import WebErrorParser
from soc_collector.parsers.webformat import COMBINED, compile_format
from tests.lab import web_scenario as plan
from tests.lab.labkit.env import ATTACKER, BACKEND, CLIENT, NETWORK, Lab
from tests.lab.labkit.target import STATE_DIR, wait_until
from tests.lab.labkit.web import (
    ACCESS,
    CUSTOM,
    CUSTOM_TEMPLATE,
    ERROR,
    NGINX_TZ,
    SOCKET,
    WebTarget,
)
from tests.lab.labkit.webtraffic import Traffic
from tests.lab.scenario import counter_total, delivered, observe

pytestmark = pytest.mark.skipif(
    os.environ.get("SOC_LAB_LABEL_VALUE") != "collector-day13",
    reason="Day 13 lab: set SOC_LAB_LABEL_VALUE=collector-day13",
)

SCAN = 25  # distinct 404 paths (web.not_found_scan: >= 10 distinct and >= 20 hits by default)
BOOM = 25  # 502 responses (web.server_errors: 20 by default, rule disabled until enabled here)
NO_ACCESS_LINE = {"empty_connection"}  # a connection that sent nothing: nginx logs no request


@dataclass
class Run:
    target: WebTarget
    api_key: str
    attacker: Traffic
    client: Traffic
    access: list[str] = field(default_factory=list)
    custom: list[str] = field(default_factory=list)
    error: list[str] = field(default_factory=list)
    counters: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    unix_status: int | None = None
    version: str = ""


def _addr(lab: Lab, target: WebTarget, container: str, family: str) -> str:
    return target.ip6(container) if family == "6" else target.ip(container)


def _traffic(lab: Lab, target: WebTarget, container: str) -> Traffic:
    return Traffic(
        client=container,
        target_host={"4": target.ip(), "6": target.ip6()},
        sources={"4": target.ip(container), "6": target.ip6(container)},
    )


def _unix_request(lab: Lab, target: WebTarget) -> int | None:
    """A request over the unix-socket listener, from inside the nginx container."""
    code = (
        "import socket;s=socket.socket(socket.AF_UNIX);s.settimeout(5);s.connect('" + SOCKET + "');"
        "s.sendall(b'GET /unix-missing HTTP/1.1\\r\\nHost: lab.test\\r\\nConnection: close\\r\\n\\r\\n');"
        "print(s.recv(100).split(b' ')[1].decode())"
    )
    out = str(lab.exec(target.container, ["python3", "-c", code]).stdout).strip()
    return int(out) if out.isdigit() else None


def _build(lab: Lab, target: WebTarget) -> Run:
    attacker = _traffic(lab, target, ATTACKER)
    client = _traffic(lab, target, CLIENT)
    plan.plan_normal(attacker)
    plan.plan_error_statuses(attacker)
    plan.plan_attack(attacker)
    plan.plan_scan(attacker, SCAN)
    plan.plan_malformed(attacker)
    plan.plan_secrets_and_forgery(attacker)
    plan.plan_long(attacker)
    plan.plan_families(attacker)
    plan.plan_server_errors(attacker, BOOM)
    plan.plan_baseline(client)
    run = Run(target, lab.new_ingest_key(allowed_apps=["nginx"]), attacker, client)
    attacker.run(lab)
    run.unix_status = _unix_request(lab, target)
    client.run(lab)
    return run


@pytest.fixture(scope="module", params=["ubuntu", "rocky"])
def run(request: pytest.FixtureRequest, lab: Lab) -> Iterator[Run]:
    target: WebTarget = request.getfixturevalue(f"nginx_{request.param}")
    result = _build(lab, target)
    result.version = target.nginx_version()
    result.access = target.log_lines(ACCESS)
    result.custom = target.log_lines(CUSTOM)
    result.error = target.log_lines(ERROR)
    target.configure_web(result.api_key)
    target.wipe_collector_state()
    target.start_collector()
    total = len([ln for ln in result.access if ln.strip()])
    assert wait_until(lambda: _quiet(target), 90), target.run_log()[-800:]
    status = target.status()
    result.counters = status["counters"]
    # Events with a client are destined for this host; client-less ones (category "system") are
    # attributed to the host itself, so both are recognised by the nginx address.
    result.events = [
        e
        for e in lab.events()
        if e["source_app"] == "nginx" and target.ip() in (e.get("destination_ip"), e["source_ip"])
    ]
    observe(f"{request.param}.version", result.version)
    observe(f"{request.param}.lines", {"access": total, "error": len(result.error)})
    yield result
    if target.alive():
        target.signal("TERM")
        target.exit_code()


def _quiet(target: WebTarget) -> bool:
    status = target.status()
    gauges = status.get("gauges", {})
    c = status.get("counters", {})
    return (
        status.get("state") == "running"
        and int(gauges.get("pending_events", 1)) == 0
        and int(gauges.get("in_flight_lines", 1)) == 0
        and int(c.get("lines_read", 0)) > 0
        and delivered(target, at_least=1)
    )


# --- environment -----------------------------------------------------------------------------


def test_real_nginx_and_real_log_files(run: Run) -> None:
    assert run.version.startswith("nginx version: nginx/")
    observe(f"{run.target.distro}.nginx", run.version)
    listing = str(
        run.target.sh("ls -l /var/log/nginx; ps -o user= -C nginx | sort | uniq -c").stdout
    )
    assert "lab-combined.log" in listing
    assert "error.log" in listing
    assert run.access, "nginx wrote no access log"
    assert run.error, "nginx wrote no error log"


def test_the_traffic_was_genuine(run: Run) -> None:
    """The client saw real HTTP responses; surprises are recorded, not hidden."""
    seen = Counter((s.label, s.status) for s in run.attacker.sent + run.client.sent)
    observe(f"{run.target.distro}.client_statuses", {f"{k[0]}:{k[1]}": v for k, v in sorted(seen.items(), key=str)})  # fmt: skip
    assert seen[("normal", 200)] == 4
    assert seen[("redirect", 301)] == 1
    assert seen[("not_found", 404)] == 3
    assert seen[("forbidden_rule", 403)] == 1
    assert seen[("teapot", 418)] == 1
    assert seen[("unauthorized_none", 401)] == 1
    assert seen[("too_large", 413)] == 1
    assert seen[("bad_gateway", 502)] == BOOM
    assert seen[("upstream_timeout", 504)] == 1
    assert seen[("limited", 429)] >= 1
    assert seen[("garbage", 400)] == 1
    assert run.unix_status == 404


# --- reconciliation: sent -> logged -> parsed -> stored ----------------------------------------


def _expected_logged(run: Run) -> list[Any]:
    return [s for s in run.attacker.sent if s.label not in NO_ACCESS_LINE]


def test_every_request_is_in_the_access_log_in_order(run: Run) -> None:
    """One line per request that reached nginx, in send order (requests are strictly serial)."""
    attacker = [s for s in run.attacker.sent if s.label not in NO_ACCESS_LINE]
    expected: list[tuple[str, int | None]] = [(s.label, s.status) for s in attacker]
    expected.append(("unix", run.unix_status))
    expected += [(s.label, s.status) for s in run.client.sent]
    observe(f"{run.target.distro}.access_total", len(run.access))
    assert len(run.access) == len(expected), (len(run.access), len(expected))
    results = _parse_all(run.access, WebAccessParser(COMBINED))
    mismatches: list[tuple[Any, ...]] = []
    for (label, status), line, result in zip(expected, run.access, results, strict=True):
        if isinstance(result, WebParsed) and isinstance(result.record, WebAccessRecord):
            if status is not None and result.record.status != status:
                mismatches.append((label, status, result.record.status))
        elif label not in ("uri_20k", "unix"):
            mismatches.append((label, status, line[:100]))
    observe(f"{run.target.distro}.order_mismatches", mismatches)
    assert not mismatches, mismatches


def _parse_all(lines: list[str], parser: Any) -> list[Any]:
    return [parser.parse(line) for line in lines]


def test_every_real_access_line_parses_and_matches_what_was_sent(run: Run) -> None:
    results = _parse_all(run.access, WebAccessParser(COMBINED))
    records: list[WebAccessRecord] = []
    failures: list[tuple[str, str]] = []
    for line, result in zip(run.access, results, strict=True):
        if isinstance(result, WebParsed) and isinstance(result.record, WebAccessRecord):
            records.append(result.record)
        else:
            failures.append((type(result).__name__, line[:160]))
    observe(f"{run.target.distro}.access_parse_failures", failures)
    large = [f for f in failures if "uri_20k" in f[1] or len(f[1]) > 150]
    assert len(failures) <= len(large) + 2, failures  # only what is intentionally over the limit
    by_status = Counter(r.status for r in records)
    sent_status = Counter(
        s.status
        for s in [*_expected_logged(run), *run.client.sent]
        if s.status is not None and s.label != "uri_20k"
    )
    for status, count in sent_status.items():
        assert by_status[status] >= count, (status, count, by_status)


def test_client_attribution_ipv4_ipv6_mapped_and_unix(run: Run) -> None:
    results = _parse_all(run.access, WebAccessParser(COMBINED))
    records = [r.record for r in results if isinstance(r, WebParsed)]
    ips = Counter(r.remote_ip for r in records if isinstance(r, WebAccessRecord))
    attacker4 = run.target.ip(ATTACKER)
    attacker6 = run.target.ip6(ATTACKER)
    assert ips[attacker4] > 0
    assert ips[run.target.ip(CLIENT)] > 0
    assert ips[attacker6] == 2  # two native IPv6 requests
    mapped = [r for r in records if isinstance(r, WebAccessRecord) and r.ipv4_mapped]
    assert len(mapped) == 2
    assert all(r.remote_ip == attacker4 for r in mapped)
    unix_lines = [ln for ln in run.access if ln.startswith("unix:")]
    assert len(unix_lines) == 1
    assert isinstance(_parse_all(unix_lines, WebAccessParser(COMBINED))[0], Failed)  # counted
    # the forwarded header is never trusted: the spoofing request is attributed to its socket peer
    spoof = next(r for r in records if isinstance(r, WebAccessRecord) and r.path == "/missing-xff")
    assert spoof.remote_ip == attacker4


def test_the_custom_format_parses_the_same_requests(run: Run) -> None:
    custom = WebAccessParser(compile_format(CUSTOM_TEMPLATE))
    combined = [
        r.record
        for r in _parse_all(run.access, WebAccessParser(COMBINED))
        if isinstance(r, WebParsed) and isinstance(r.record, WebAccessRecord)
    ]
    # lab-custom.log holds only the :8080 server's requests, in the same order as combined.
    mine = [
        r.record
        for r in _parse_all(run.custom, custom)
        if isinstance(r, WebParsed) and isinstance(r.record, WebAccessRecord)
    ]
    pairs, at = [], 0
    for y in mine:
        while at < len(combined) and (combined[at].path, combined[at].status) != (y.path, y.status):
            at += 1
        assert at < len(combined), f"custom line without a combined counterpart: {y.path}"
        pairs.append((combined[at], y))
        at += 1
    observe(f"{run.target.distro}.custom_pairs", {"custom_lines": len(run.custom), "parsed": len(mine)})  # fmt: skip
    assert len(mine) >= len(run.custom) - 1  # at most the one over-long line is not parsed
    for x, y in pairs:
        assert (x.remote_ip, x.status, x.method, x.path) == (
            y.remote_ip,
            y.status,
            y.method,
            y.path,
        )
    timed = [y for _, y in pairs if y.request_time is not None]
    assert timed, "request_time was not parsed from the custom format"
    assert any(y.host == "lab.test" for _, y in pairs)


def test_escaping_and_redaction_in_real_lines(run: Run) -> None:
    results = _parse_all(run.access, WebAccessParser(COMBINED))
    records = [r.record for r in results if isinstance(r, WebParsed) and isinstance(r.record, WebAccessRecord)]  # fmt: skip
    # nginx escaped the quote/backslash/control bytes; the parser sees data, not structure.
    quoted = [ln for ln in run.access if "\\x22" in ln]
    assert quoted, "nginx did not log the escaped quote"
    assert all(ln.count('"') % 2 == 0 for ln in run.access)
    ua = next(r for r in records if r.path == "/missing-ua")
    assert ua.user_agent is not None
    secret = next(r for r in records if r.path == "/cb-missing")
    assert secret.query is not None
    assert "hunter2" not in secret.query
    assert plan_value_absent(secret.query)
    ref = next(r for r in records if r.path == "/missing-ref")
    assert ref.referrer is not None
    assert "pw" not in ref.referrer.split("@")[0]
    assert "abc&" not in ref.referrer
    forged = next(r for r in records if r.path == "/private/forged")
    assert forged.suspicious_syntax
    assert forged.status == 401
    assert forged.path == "/private/forged"
    assert forged.method == "GET"
    long_user = next(r for r in records if r.path == "/private/long")
    assert long_user.suspicious_syntax


def plan_value_absent(query: str) -> bool:
    return "a1B2c3D4e5F6g7H8" not in query


def test_no_event_or_raw_leaks_a_secret(run: Run) -> None:
    blob = json.dumps(run.events)
    assert "hunter2" not in blob
    assert "a1B2c3D4e5F6g7H8" not in blob
    assert "labuser:wrong-pw" not in blob
    assert "wrong-pw" not in blob
    assert "u:pw@" not in blob


# --- the error log ---------------------------------------------------------------------------


def test_real_error_log_parsing_and_classification(run: Run) -> None:
    parser = WebErrorParser(ZoneInfo(NGINX_TZ))
    parsed = [(line, parser.parse(line)) for line in run.error if line.strip()]
    records = [
        (line, r.record)
        for line, r in parsed
        if isinstance(r, WebParsed) and isinstance(r.record, WebErrorRecord)
    ]
    failed = [line[:140] for line, r in parsed if not isinstance(r, WebParsed)]
    observe(f"{run.target.distro}.error_unparsed", failed)
    observe(f"{run.target.distro}.error_kinds", {f"{k[0]}:{k[1]}": v for k, v in Counter((r.level, r.error_kind) for _, r in records).items()})  # fmt: skip
    assert not failed, failed
    kinds = Counter(r.error_kind for _, r in records if r.level in ("warn", "error", "crit"))
    for kind in ("file_not_found", "access_forbidden", "rate_limited", "upstream_timeout",
                 "upstream_error", "auth_user_unknown", "auth_password_mismatch",
                 "body_too_large"):  # fmt: skip
        assert kinds[kind] >= 1, (kind, kinds)
    attacker4 = run.target.ip(ATTACKER)
    notfound = [r for _, r in records if r.error_kind == "file_not_found" and r.path == "/missing-0.html"]  # fmt: skip
    assert notfound
    assert notfound[0].client_ip == attacker4
    assert notfound[0].method == "GET"
    # the request echoed into the trailer is data: a forged ", client: 10.9.9.9" never wins
    assert all(r.client_ip != "10.9.9.9" for _, r in records)
    stamps = [r.timestamp for _, r in records]
    assert all(s.tzinfo is not None for s in stamps)
    assert max(stamps) - min(stamps) < timedelta(hours=1)


# --- accounting and events ---------------------------------------------------------------------


def test_every_line_is_accounted_for_and_nothing_was_rejected(run: Run) -> None:
    c = run.counters
    observe(f"{run.target.distro}.counters", c)
    assert c["lines_read"] == len(run.access) + len([ln for ln in run.error if ln is not None])
    accounted = (
        counter_total(c["records_parsed"])
        + counter_total(c["lines_suppressed"])
        + c["lines_ignored"]
        + counter_total(c["parse_failures"])
    )
    assert accounted == c["lines_read"]
    assert c["events_rejected"] == 0
    # Exactly two counted failures, both expected: the 20 KiB URI (over the 16 KiB line limit)
    # and the unix-socket client, whose $remote_addr is "unix:" and not an address.
    assert c["parse_failures"] == {"line_too_long": 1, "non_ip_source": 1}, c["parse_failures"]


def test_backend_events_match_the_logs(run: Run) -> None:
    access = [e for e in run.events if e["action"] in ("http_request", "web_login")]
    errors = [e for e in run.events if e["action"] == "nginx_error"]
    results = _parse_all(run.access, WebAccessParser(COMBINED))
    expected = [
        r.record for r in results
        if isinstance(r, WebParsed) and isinstance(r.record, WebAccessRecord)
        and (r.record.status >= 400 or r.record.malformed_request)
    ]  # fmt: skip
    observe(f"{run.target.distro}.events", {"access": len(access), "error": len(errors), "expected_access": len(expected)})  # fmt: skip
    assert len(access) == len(expected)
    parsed_errors = [
        r.record
        for r in _parse_all(
            [ln for ln in run.error if ln.strip()], WebErrorParser(ZoneInfo(NGINX_TZ))
        )
        if isinstance(r, WebParsed) and isinstance(r.record, WebErrorRecord)
    ]
    warn_up = [r for r in parsed_errors if level_rank(r.level) >= level_rank("warn")]
    have = Counter((e["metadata"]["level"], e["metadata"]["error_kind"], e["metadata"].get("path")) for e in errors)  # fmt: skip
    want = Counter((r.level, r.error_kind, r.path) for r in warn_up)
    observe(f"{run.target.distro}.error_event_diff", {str(k): v for k, v in (want - have).items()})
    assert have == want, (want - have, have - want)
    # nginx caps an error-log line at 2048 bytes, so the 7000-character URI's error line loses its
    # ", client: ..." trailer: it is kept as a client-less system event attributed to the host.
    clientless = [e for e in run.events if e["category"] != "web"]
    assert len(clientless) == 1, [e["description"][:80] for e in clientless]
    assert clientless[0]["metadata"]["level"] == "error"
    assert clientless[0]["source_ip"] == run.target.ip()
    assert len({e["fingerprint"] if "fingerprint" in e else e["id"] for e in run.events}) == len(run.events)  # fmt: skip
    statuses = Counter(e["metadata"].get("status_code") for e in access)
    assert statuses == Counter(r.status for r in expected)
    sources = Counter(e["source_ip"] for e in access)
    assert sources[run.target.ip(ATTACKER)] > 0
    assert run.target.ip6(ATTACKER) in sources
    assert all(e["source_ip"] for e in run.events)
    assert not any("unix:" in str(e["source_ip"]) for e in run.events)


def test_raw_lines_are_real_log_lines_and_bounded(run: Run) -> None:
    real = set(run.access) | set(run.error)
    checked = 0
    for e in run.events:
        detail = run.target.lab.event_detail(e["id"])
        raw = detail.get("raw")
        assert raw is not None
        assert len(raw) <= 8192
        if len(raw) < 8000 and "***" not in raw:
            assert raw in real, raw[:200]
        checked += 1
        if checked >= 60:
            break
    assert checked


# --- detection ---------------------------------------------------------------------------------


def _alerts(lab: Lab, run: Run) -> list[dict[str, Any]]:
    ids = {e["id"] for e in run.events}
    lab.exec(BACKEND, ["python", "-m", "app.cli", "detect"])
    items = lab.api("GET", "/alerts?limit=200").json()["items"]
    return [a for a in items if a["rule_key"].startswith("web.") and ids & set(a["evidence_event_ids"])]  # fmt: skip


def test_the_web_rules_fire_on_the_attacker_and_not_on_the_baseline(lab: Lab, run: Run) -> None:
    lab.api("PATCH", "/rules/web.server_errors", body={"enabled": True})
    alerts = _alerts(lab, run)
    keys = {(a["rule_key"], tuple(a["entities"]["ips"])) for a in alerts}
    observe(f"{run.target.distro}.alerts", sorted(map(str, keys)))
    attacker = run.target.ip(ATTACKER)
    client = run.target.ip(CLIENT)
    fired = {a["rule_key"] for a in alerts if attacker in a["entities"]["ips"]}
    assert fired >= {"web.suspicious_requests", "web.not_found_scan", "web.server_errors"}, fired
    for alert in alerts:  # attempts, never confirmed exploitation
        assert "confirmed" not in alert["description"].lower() or "not confirmed" in alert["description"].lower()  # fmt: skip
    benign = {client, run.target.ip6(CLIENT)}
    false_positives = [a["rule_key"] for a in alerts if benign & set(a["entities"]["ips"])]
    observe(f"{run.target.distro}.baseline_false_positives", false_positives)
    assert false_positives == [], false_positives


def test_baseline_margins(run: Run) -> None:
    """How close the benign client came to each provisional threshold (recorded, not guessed)."""
    client_ip = run.target.ip(CLIENT)
    events = [e for e in run.events if e["source_ip"] == client_ip]
    assert events, "the baseline client produced no events at all"
    paths: Counter[Any] = Counter()
    for e in events:
        if e["metadata"].get("status_code") == 404:
            paths[e["metadata"].get("path")] += 1
    observe(
        f"{run.target.distro}.baseline_margin",
        {"events": len(events), "404_hits": sum(paths.values()), "404_distinct": len(paths)},
    )
    assert len(paths) < 10  # min_distinct_paths default
    _ = NETWORK


# --- configuration safety ----------------------------------------------------------------------


def _stop(run: Run) -> None:
    if run.target.alive():
        run.target.signal("TERM")
        run.target.exit_code()


def test_a_source_that_does_not_allow_nginx_halts_with_an_operator_action(
    lab: Lab, run: Run
) -> None:
    """The backend rejects ``source_app`` nginx; the collector must stop, say why, and not advance."""
    _stop(run)
    target = run.target
    key = lab.new_ingest_key(allowed_apps=["sshd"])
    target.configure_web(key, sources=[(ACCESS, "nginx_access")])
    target.wipe_collector_state()
    target.start_collector_expect_failure()
    code = target.exit_code(60)
    log = target.run_log()
    status = target.status()
    state_files = str(target.sh(f"find {STATE_DIR} -type f | sort", user="soc-collector").stdout)
    observe(f"{target.distro}.allowed_apps_halt", {"exit": code, "log_tail": log[-600:], "files": state_files})  # fmt: skip
    assert code != 0
    assert "nginx" in log, log[-600:]
    assert "allowed_apps" in log, log[-600:]
    assert int(status.get("counters", {}).get("events_sent", 0)) == 0
    assert "Traceback" not in log
    assert key not in log
    # nothing was confirmed, so no checkpoint may have moved past the start of the log
    document = json.loads(str(target.sh(f"cat {STATE_DIR}/checkpoint.json", user="soc-collector").stdout))  # fmt: skip
    offsets = list(_offsets(document))
    observe(f"{target.distro}.halt_checkpoint", document)
    assert all(offset == 0 for offset in offsets), document  # nothing confirmed, nothing advanced


def _offsets(node: Any) -> Iterator[int]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "offset" and isinstance(value, int):
                yield value
            else:
                yield from _offsets(value)
    elif isinstance(node, list):
        for item in node:
            yield from _offsets(item)


def test_the_distributions_stock_access_log_format(run: Run) -> None:
    """The package's own default access_log, untouched by the lab (server on :8083)."""
    traffic = _traffic(run.target.lab, run.target, CLIENT)
    for i in range(4):
        traffic.get("stock", f"/stock-missing-{i}", port=8083)
    traffic.run(run.target.lab)
    assert [s.status for s in traffic.sent] == [404] * 4
    lines = [
        ln for ln in run.target.log_lines("/var/log/nginx/access.log") if "stock-missing" in ln
    ]
    assert len(lines) == 4
    results = _parse_all(lines, WebAccessParser(COMBINED))
    kinds = Counter(type(r).__name__ for r in results)
    observe(f"{run.target.distro}.stock_format", {"sample": lines[0], "parse": dict(kinds)})
    if run.target.distro == "ubuntu":
        assert kinds == {"WebParsed": 4}  # the built-in combined format
    else:
        # Rocky's `main` ends in "$http_x_forwarded_for", a header the collector never reads.
        assert kinds == {"Failed": 4}, kinds
        assert lines[0].endswith('"-"') or lines[0].rstrip().endswith('"')
