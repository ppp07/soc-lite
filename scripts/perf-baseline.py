#!/usr/bin/env python3
"""Performance baseline through the real stack (Day 18). Standard library only.

Run against a DISPOSABLE stack only (it creates users, keys, events, incidents and executions):

    PERF_URL=http://127.0.0.1:18080 PERF_ADMIN=... PERF_PASSWORD=... scripts/perf-baseline.py limit
    PERF_URL=... PERF_ADMIN=... PERF_PASSWORD=... scripts/perf-baseline.py bench [--events N]

``limit``  sends two full batches with the stack's default ingest rate limit and reports what the
           throttle does (it is a control, not a performance ceiling).
``bench``  needs a stack whose SOC_INGEST_RATE_LIMIT_PER_MINUTE is raised and whose background
           detector is slow (see docs/day18-hardening-report.md). It measures ingestion, detection,
           correlation, list/filter queries, audit queries and simulated response execution.

Numbers are a baseline for THIS machine and THIS data shape, not targets and not a capacity claim.
Latency is wall-clock through nginx, so it includes the proxy hop.
"""

import argparse
import json
import secrets
import statistics
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from os import environ
from typing import Any

URL = environ.get("PERF_URL", "").rstrip("/")
ADMIN = environ.get("PERF_ADMIN", "")
PASSWORD = environ.get("PERF_PASSWORD", "")
if not (URL and ADMIN and PASSWORD):
    sys.exit("set PERF_URL, PERF_ADMIN and PERF_PASSWORD")
API = f"{URL}/api/v1"


def call(
    method: str, path: str, token: str | None = None, body: Any = None, key: str | None = None
) -> tuple[int, Any, float]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{API}{path}", data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if key:
        req.add_header("X-API-Key", key)
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            raw, status = r.read(), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    took = time.perf_counter() - start
    try:
        return status, json.loads(raw or b"null"), took
    except json.JSONDecodeError:
        return status, raw, took


def login(user: str, password: str) -> str:
    status, body, _ = call("POST", "/auth/login", body={"username": user, "password": password})
    if status != 200:
        sys.exit(f"login failed for {user}: {status}")
    return str(body["access_token"])


def pct(values: list[float], q: float) -> float:
    s = sorted(values)
    return s[min(len(s) - 1, int(q * len(s)))]


def lat(values: list[float]) -> dict[str, float]:
    ms = [v * 1000 for v in values]
    return {
        "n": len(ms),
        "p50_ms": round(statistics.median(ms), 1),
        "p95_ms": round(pct(ms, 0.95), 1),
        "max_ms": round(max(ms), 1),
    }


def make_events(n: int, tag: str, offset: int) -> list[dict[str, Any]]:
    """A realistic mix: mostly benign logins and web hits, with a few hostile actors."""
    now = datetime.now(UTC)
    out: list[dict[str, Any]] = []
    for i in range(n):
        k = offset + i
        at = (now - timedelta(seconds=(k % 3000))).isoformat()
        r = k % 10
        if r < 5:  # benign login success from one of 200 users/addresses
            out.append({
                "timestamp": at, "category": "authentication", "action": "ssh_login",
                "outcome": "success", "severity": "low", "description": "login",
                "source_ip": f"198.51.100.{k % 200 + 1}", "source_app": "sshd",
                "metadata": {"username": f"user{k % 200}"}, "fingerprint": f"{tag}-{k}",
            })  # fmt: skip
        elif r < 8:  # benign web
            out.append({
                "timestamp": at, "category": "web", "action": "http_request",
                "outcome": "success", "severity": "low", "description": "GET",
                "source_ip": f"192.0.2.{k % 200 + 1}", "source_app": "nginx",
                "metadata": {"method": "GET", "path": f"/page/{k % 50}", "status_code": 200,
                             "user_agent": "Mozilla/5.0"},
                "fingerprint": f"{tag}-{k}",
            })  # fmt: skip
        elif r < 9:  # hostile failed logins from 5 attackers
            out.append({
                "timestamp": at, "category": "authentication", "action": "ssh_login",
                "outcome": "failure", "severity": "medium", "description": "failed login",
                "source_ip": f"203.0.113.{k % 5 + 1}", "source_app": "sshd",
                "metadata": {"username": "root"}, "fingerprint": f"{tag}-{k}",
            })  # fmt: skip
        else:  # hostile 404 scanning from 5 attackers
            out.append({
                "timestamp": at, "category": "web", "action": "http_request",
                "outcome": "failure", "severity": "low", "description": "GET 404",
                "source_ip": f"203.0.113.{k % 5 + 10}", "source_app": "nginx",
                "metadata": {"method": "GET", "path": f"/probe/{k}", "status_code": 404,
                             "user_agent": "sqlmap/1.7"},
                "fingerprint": f"{tag}-{k}",
            })  # fmt: skip
    return out


def new_key(token: str, name: str) -> str:
    status, body, _ = call("POST", "/api-keys", token, {"name": name})
    assert status == 201, (status, body)
    return str(body["api_key"])


def cmd_limit() -> None:
    token = login(ADMIN, PASSWORD)
    key = new_key(token, f"perf-limit-{secrets.token_hex(3)}")
    tag = secrets.token_hex(3)
    results = []
    for batch in range(2):
        status, body, took = call(
            "POST", "/ingest/events", body={"events": make_events(500, tag, batch * 500)}, key=key
        )
        results.append({"batch": batch + 1, "events": 500, "status": status, "seconds": round(took, 3)})
    print(json.dumps({"default_rate_limit_check": results}, indent=2))


def cmd_bench(total: int) -> None:
    token = login(ADMIN, PASSWORD)
    report: dict[str, Any] = {"events_target": total}
    key = new_key(token, f"perf-{secrets.token_hex(3)}")
    tag = secrets.token_hex(3)
    batch = 500

    # --- ingestion: sequential, then 4 concurrent writers -------------------------------------------
    seq_n = total // 2
    times, sent = [], 0
    t0 = time.perf_counter()
    for i in range(0, seq_n, batch):
        status, body, took = call(
            "POST", "/ingest/events", body={"events": make_events(batch, tag, i)}, key=key
        )
        assert status == 201, (status, body)
        times.append(took)
        sent += batch
    wall = time.perf_counter() - t0
    report["ingest_sequential"] = {"batch_size": batch, "events": sent,
        "events_per_second": round(sent / wall), **lat(times)}  # fmt: skip

    conc_n = total - seq_n
    offsets = list(range(seq_n, seq_n + conc_n, batch))

    def send(off: int) -> float:
        status, body, took = call(
            "POST", "/ingest/events", body={"events": make_events(batch, tag, off)}, key=key
        )
        assert status == 201, (status, body)
        return took

    t0 = time.perf_counter()
    with ThreadPoolExecutor(4) as pool:
        ctimes = list(pool.map(send, offsets))
    wall = time.perf_counter() - t0
    report["ingest_4_concurrent"] = {"batch_size": batch, "events": len(offsets) * batch,
        "events_per_second": round(len(offsets) * batch / wall), **lat(ctimes)}  # fmt: skip

    # --- duplicate delivery: the same batch again must add nothing ---------------------------------
    status, body, took = call(
        "POST", "/ingest/events", body={"events": make_events(batch, tag, 0)}, key=key
    )
    report["ingest_duplicate_batch"] = {"status": status, "seconds": round(took, 3), "response": body}

    # --- detection over everything ingested --------------------------------------------------------
    status, body, took = call("POST", "/detection/run", token)
    assert status == 200, (status, body)
    report["detection_run"] = {"seconds": round(took, 2), "summary": body}

    # --- correlation ---------------------------------------------------------------------------------
    status, body, took = call("POST", "/incidents/correlate", token)
    assert status == 200, (status, body)
    report["correlation_run"] = {"seconds": round(took, 2), "summary": body}

    # --- read queries: 40 calls each, sequential --------------------------------------------------
    def probe(path: str, n: int = 40) -> dict[str, float]:
        ts = []
        for _ in range(n):
            status, _, took = call("GET", path, token)
            assert status == 200, (path, status)
            ts.append(took)
        return lat(ts)

    report["queries"] = {
        "events_page_50": probe("/events?limit=50"),
        "events_filter_ip_category": probe("/events?source_ip=203.0.113.1&category=authentication&limit=50"),
        "alerts_page_50": probe("/alerts?limit=50"),
        "alerts_filter_status_severity": probe("/alerts?status=new&severity=high&limit=50"),
        "incidents_page": probe("/incidents?limit=50"),
        "incidents_filter_status": probe("/incidents?status=open&limit=50"),
        "audit_page_50": probe("/audit?limit=50"),
        "audit_filter_action": probe("/audit?action=auth.login&limit=50"),
        "dashboard_summary": probe("/dashboard/summary"),
    }

    # --- simulated response: request -> approve (a second admin) -> run -----------------------------
    status, body, _ = call("GET", "/incidents?limit=1", token)
    incident = body["items"][0]["id"] if status == 200 and body["items"] else None
    if incident:
        pw = "Perf-" + secrets.token_urlsafe(14)
        approver = f"perf-approver-{secrets.token_hex(3)}"
        call("POST", "/users", token, {"username": approver, "email": f"{approver}@example.com",
                                       "password": pw, "role": "admin"})  # fmt: skip
        atoken = login(approver, pw)
        _, pbs, _ = call("GET", "/response/playbooks", token)
        playbooks = [p for p in pbs["items"] if p.get("enabled", True)]
        steps = []
        if playbooks:
            ts_req, ts_app, ts_run = [], [], []
            for pb in playbooks[:3]:
                s1, ex, t1 = call("POST", f"/response/incidents/{incident}/executions", token,
                                  {"playbook_id": pb["id"]})  # fmt: skip
                if s1 != 201:
                    steps.append({"playbook": pb.get("name"), "request_status": s1})
                    continue
                s2, _, t2 = call("POST", f"/response/executions/{ex['id']}/approve", atoken, {})
                s3, done, t3 = call("POST", f"/response/executions/{ex['id']}/run", token)
                ts_req.append(t1); ts_app.append(t2); ts_run.append(t3)  # noqa: E702
                steps.append({"playbook": pb.get("name"), "approve": s2, "run": s3,
                              "final_status": done.get("status") if isinstance(done, dict) else None})  # fmt: skip
            report["response_execution"] = {
                "request_ms": [round(v * 1000, 1) for v in ts_req],
                "approve_ms": [round(v * 1000, 1) for v in ts_app],
                "run_ms": [round(v * 1000, 1) for v in ts_run],
                "runs": steps,
            }
        else:
            report["response_execution"] = "no enabled playbooks (run `python -m app.cli seed-playbooks`)"
    else:
        report["response_execution"] = "no incident was produced by correlation"

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("limit")
    b = sub.add_parser("bench")
    b.add_argument("--events", type=int, default=20000)
    ns = parser.parse_args()
    cmd_limit() if ns.cmd == "limit" else cmd_bench(ns.events)
