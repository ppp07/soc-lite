#!/usr/bin/env python3
"""Measure event and audit query cost on a DISPOSABLE MongoDB (Day 14, ADR-0016).

Run from ``backend/`` so the app's own query builder and index definitions are used::

    docker run -d --name socopslab-mongo --label com.soc-lite.lab=operator-day14 \
        -p 127.0.0.1:27119:27017 --memory 1500m --tmpfs /data/db:size=1g mongo:8 \
        --wiredTigerCacheSizeGB 0.4
    uv run python ../scripts/bench-event-queries.py --events 300000 --audit 200000

SAFETY: refuses to run unless the target is 127.0.0.1 and the container publishing that port
carries the label ``com.soc-lite.lab=operator-day14``. It writes only to databases named
``socops_bench_*`` and drops them when done. Never point it at anything holding real data.

Phases per collection: (1) the indexes that existed before Day 14, (2) plus the Day 14 additions from app/db/indexes.py. For each
query it records ``explain('executionStats')`` (documents examined per document returned, the
plan) and the median wall-clock time of the real query, and for the candidates the cost they add
to inserts. Output: a table on stdout and JSON at ``--out``.
"""

import argparse
import json
import random
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from bson import ObjectId  # noqa: E402
from pymongo import ASCENDING, DESCENDING, IndexModel, MongoClient  # noqa: E402

from app.db.indexes import index_definitions  # noqa: E402
from app.modules.audit.repository import AuditFilter  # noqa: E402
from app.modules.audit.repository import build_query as audit_query  # noqa: E402
from app.modules.events.repository import EventFilter  # noqa: E402
from app.modules.events.repository import build_query as event_query  # noqa: E402
from app.modules.events.schemas import Category  # noqa: E402

LAB_LABEL = "operator-day14"
DB = "socops_bench_events"
LIMIT = 200
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
DAYS = 30

# The Day 14 additions to the application's own definitions (app/db/indexes.py). The benchmark's
# "before" phase is the same definitions without them, so the "after" phase is what ships.
DAY14_EVENTS = {"web_status_ts_id", "web_path_ts_id", "username_ts_id"}
DAY14_AUDIT = {"ts_id", "actor_ts_id", "action_ts_id", "target_ts_id", "ip_ts_id", "request_id"}


def guard(uri: str) -> None:
    parsed = urlparse(uri)
    if parsed.hostname != "127.0.0.1" or not parsed.port:
        sys.exit("refusing: the URI must be mongodb://127.0.0.1:<port>")
    out = subprocess.run(  # noqa: S603
        ["docker", "ps", "--filter", f"publish={parsed.port}", "--format", "{{.Names}}"],  # noqa: S607
        capture_output=True, text=True, check=True, timeout=30,
    ).stdout.split()  # fmt: skip
    if len(out) != 1:
        sys.exit(f"refusing: expected exactly one container publishing {parsed.port}, got {out}")
    label = subprocess.run(  # noqa: S603
        ["docker", "inspect", out[0], "--format", '{{index .Config.Labels "com.soc-lite.lab"}}'],  # noqa: S607
        capture_output=True, text=True, check=True, timeout=30,
    ).stdout.strip()  # fmt: skip
    if label != LAB_LABEL:
        sys.exit(f"refusing: container {out[0]!r} is not labelled com.soc-lite.lab={LAB_LABEL}")
    print(f"target: container {out[0]} (label ok)")


# --- synthetic data ------------------------------------------------------------------------------

PATHS = [f"/page/{i}" for i in range(4000)] + ["/", "/index.html", "/static/app.js", "/search"]
SCAN = ["/wp-login.php", "/wp-admin/", "/.env", "/admin", "/phpmyadmin/", "/.git/config", "/xmlrpc.php"]
HOSTS = ["shop.test", "www.shop.test", "api.shop.test"]
USERS = [f"user{i}" for i in range(300)] + ["alice", "bob", "root"]
IPS = [f"203.0.{i // 250}.{i % 250 + 1}" for i in range(2000)]
RAW = '203.0.113.9 - - [06/Dec/2026:12:00:00 +0000] "GET /x HTTP/1.1" 404 153 "-" "Mozilla/5.0"' * 2


def make_events(n: int, rng: random.Random, start_id: int = 0) -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    span = DAYS * 86400
    for i in range(n):
        ts = NOW - timedelta(seconds=rng.random() * span)
        roll = rng.random()
        if roll < 0.75:  # web access events
            scan = rng.random() < 0.15
            status = rng.choices([200, 301, 304, 404, 403, 500, 502], [70, 5, 5, 12, 3, 4, 1])[0]
            if scan:
                status = 404 if rng.random() < 0.9 else 403
            path = rng.choice(SCAN) if scan else rng.choice(PATHS)
            if scan and rng.random() < 0.6:
                path = f"{path}{rng.randint(0, 3000)}"
            docs.append({
                "timestamp": ts, "ingested_at": ts, "category": "web", "action": "http_request",
                "outcome": "failure" if status >= 400 else "success",
                "severity": "low" if status >= 400 else "info",
                "severity_rank": 1 if status >= 400 else 0,
                "description": f"GET {path} {status}",
                "source_ip": rng.choice(IPS), "destination_ip": None, "source_app": "nginx",
                "metadata": {"status_code": status, "method": rng.choice(["GET"] * 9 + ["POST"]),
                             "path": path, "host": rng.choice(HOSTS), "bytes": rng.randint(0, 9999),
                             "user_agent": "Mozilla/5.0 (X11; Linux x86_64) bench"},
                "raw": RAW, "source_key_id": ObjectId(), "fingerprint": f"b{start_id + i}",
            })  # fmt: skip
        elif roll < 0.92:  # authentication events
            docs.append({
                "timestamp": ts, "ingested_at": ts, "category": "authentication",
                "action": "ssh_login", "outcome": rng.choice(["failure", "failure", "success"]),
                "severity": "medium", "severity_rank": 2, "description": "ssh login",
                "source_ip": rng.choice(IPS), "destination_ip": None, "source_app": "sshd",
                "metadata": {"username": rng.choice(USERS), "port": 22},
                "raw": RAW, "source_key_id": ObjectId(), "fingerprint": f"b{start_id + i}",
            })  # fmt: skip
        else:
            docs.append({
                "timestamp": ts, "ingested_at": ts, "category": "system", "action": "startup",
                "outcome": "success", "severity": "info", "severity_rank": 0, "description": "x",
                "source_ip": rng.choice(IPS), "destination_ip": None, "source_app": "agent",
                "metadata": {}, "raw": None, "source_key_id": ObjectId(),
                "fingerprint": f"b{start_id + i}",
            })  # fmt: skip
    return docs


ACTIONS = ["auth.login.success", "auth.login.failure", "user.update", "source.update", "audit.read",
           "apikey.auth.failure", "authz.denied", "rule.params_update"]  # fmt: skip
ACTORS = [str(ObjectId()) for _ in range(8)] + ["system"]


def make_audit(n: int, rng: random.Random) -> list[dict[str, Any]]:
    span = DAYS * 86400
    return [
        {
            "ts": NOW - timedelta(seconds=rng.random() * span),
            "actor_id": rng.choices(ACTORS, [3] * 8 + [60])[0], "actor_role": "admin",
            "action": rng.choices(ACTIONS, [30, 30, 5, 2, 3, 20, 4, 1])[0],
            "outcome": rng.choices(["success", "failure", "denied"], [70, 28, 2])[0],
            "target_type": "user", "target_id": f"t{rng.randint(0, 5000)}",
            "ip": rng.choice(IPS[:300]), "request_id": f"{rng.getrandbits(64):016x}",
            "details": {"reason": "bench"},
        }
        for _ in range(n)
    ]  # fmt: skip


# --- measurement ---------------------------------------------------------------------------------


def stages(plan: dict[str, Any]) -> list[str]:
    out: list[str] = []
    node: dict[str, Any] | None = plan
    while node:
        label = node["stage"] + (f"[{node['indexName']}]" if "indexName" in node else "")
        out.append(label)
        children = node.get("inputStages") or ([node["inputStage"]] if "inputStage" in node else [])
        node = children[0] if children else None
    return out


def run(coll: Any, query: dict[str, Any], sort: list[tuple[str, int]]) -> dict[str, Any]:
    command = {"find": coll.name, "filter": query, "sort": dict(sort), "limit": LIMIT}
    explain = coll.database.command("explain", command, verbosity="executionStats")
    stats = explain["executionStats"]
    plan = explain["queryPlanner"]["winningPlan"]
    times = []
    for _ in range(5):
        t0 = time.perf_counter()
        list(coll.find(query).sort(sort).limit(LIMIT))
        times.append((time.perf_counter() - t0) * 1000)
    returned = stats["nReturned"]
    return {
        "returned": returned,
        "docs_examined": stats["totalDocsExamined"],
        "keys_examined": stats["totalKeysExamined"],
        "examined_per_returned": round(stats["totalDocsExamined"] / max(returned, 1), 1),
        "median_ms": round(statistics.median(times), 1),
        "plan": " > ".join(stages(plan)),
    }


def event_cases() -> list[tuple[str, EventFilter]]:
    w7 = {"start": NOW - timedelta(days=7), "end": NOW}
    d1 = {"start": NOW - timedelta(days=1), "end": NOW}
    web = {"category": Category.WEB}
    return [
        ("control: newest events (no filter)", EventFilter()),
        ("control: source_ip, 7d", EventFilter(source_ip=IPS[5], **w7)),
        ("status_code=404, 7d", EventFilter(status_code=404, **web, **w7)),
        ("status_code=404, 24h", EventFilter(status_code=404, **web, **d1)),
        ("status_class=4, 7d", EventFilter(status_class=4, **web, **w7)),
        ("status_class=5, 7d (rare)", EventFilter(status_class=5, **web, **w7)),
        ("status_code=418, 7d (no match)", EventFilter(status_code=418, **web, **w7)),
        ("path=/admin, 7d (rare)", EventFilter(path="/admin", **web, **w7)),
        ("path_prefix=/wp-, 7d", EventFilter(path_prefix="/wp-", **web, **w7)),
        ("path_prefix=/, 7d (matches all web)", EventFilter(path_prefix="/", **web, **w7)),
        ("path_prefix=/nothing, 7d (no match)", EventFilter(path_prefix="/nothing", **web, **w7)),
        ("method=POST, 7d", EventFilter(method="POST", **web, **w7)),
        ("host=api.shop.test, 7d", EventFilter(host="api.shop.test", **web, **w7)),
        ("username=alice, 7d", EventFilter(username="alice", **w7)),
        ("status_code=404 + path_prefix=/wp-, 7d", EventFilter(status_code=404, path_prefix="/wp-", **web, **w7)),  # fmt: skip
        ("status_code=404 + source_ip, 7d", EventFilter(status_code=404, source_ip=IPS[5], **web, **w7)),  # fmt: skip
    ]


def audit_cases() -> list[tuple[str, AuditFilter]]:
    w7 = {"start": NOW - timedelta(days=7), "end": NOW}
    return [
        ("control: newest records (no filter)", AuditFilter()),
        ("actor_id", AuditFilter(actor_id=ACTORS[0])),
        ("action=authz.denied", AuditFilter(action="authz.denied")),
        ("outcome=denied", AuditFilter(outcome="denied")),
        ("outcome=denied, 7d", AuditFilter(outcome="denied", **w7)),
        ("target_id (rare)", AuditFilter(target_id="t42")),
        ("ip", AuditFilter(ip=IPS[7])),
        ("request_id (one record)", AuditFilter(request_id="0000000000000000")),
        ("action + outcome, 7d", AuditFilter(action="auth.login.failure", outcome="failure", **w7)),  # fmt: skip
    ]


def measure(db: Any, events: bool) -> dict[str, Any]:
    results: dict[str, Any] = {}
    if events:
        coll, sort = db.events, [("timestamp", DESCENDING), ("_id", DESCENDING)]
        for name, flt in event_cases():
            results[name] = run(coll, event_query(flt), sort)
        # second page of a filtered query (keyset cursor from the last document of page one)
        flt = EventFilter(status_code=404, category=Category.WEB, start=NOW - timedelta(days=7), end=NOW)
        last = list(coll.find(event_query(flt)).sort(sort).limit(LIMIT))[-1]
        q = event_query(flt)
        keyset = {"$or": [{"timestamp": {"$lt": last["timestamp"]}},
                          {"timestamp": last["timestamp"], "_id": {"$lt": last["_id"]}}]}  # fmt: skip
        results["status_code=404, 7d, PAGE 2 (keyset)"] = run(coll, {"$and": [q, keyset]}, sort)
    else:
        coll, sort = db.audit_logs, [("ts", DESCENDING), ("_id", DESCENDING)]
        for name, aflt in audit_cases():
            results[name] = run(coll, audit_query(aflt), sort)
    return results


def insert_cost(db: Any, name: str, rng: random.Random, n: int, events: bool) -> float:
    """Seconds to insert ``n`` new documents with the indexes currently on the collection."""
    docs = make_events(n, rng, start_id=10_000_000) if events else make_audit(n, rng)
    coll = db[name]
    t0 = time.perf_counter()
    for i in range(0, n, 2000):
        coll.insert_many(docs[i : i + 2000], ordered=False)
    return time.perf_counter() - t0


def table(title: str, base: dict[str, Any], cand: dict[str, Any] | None) -> None:
    print(f"\n== {title} ==")
    head = f"{'query':44} {'ret':>4} {'examined':>9} {'ex/ret':>7} {'ms':>7}  plan"
    print(head)
    for name, r in base.items():
        print(f"{name:44} {r['returned']:>4} {r['docs_examined']:>9} {r['examined_per_returned']:>7} {r['median_ms']:>7}  {r['plan']}")  # fmt: skip
        if cand is not None:
            c = cand[name]
            print(f"{'   with Day 14 indexes':44} {c['returned']:>4} {c['docs_examined']:>9} {c['examined_per_returned']:>7} {c['median_ms']:>7}  {c['plan']}")  # fmt: skip


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--uri", default="mongodb://127.0.0.1:27119")
    ap.add_argument("--events", type=int, default=300_000)
    ap.add_argument("--audit", type=int, default=200_000)
    ap.add_argument("--out", default="/tmp/d14-bench.json")  # noqa: S108
    args = ap.parse_args()
    guard(args.uri)
    rng = random.Random(14)  # noqa: S311
    client: MongoClient[dict[str, Any]] = MongoClient(args.uri, serverSelectionTimeoutMS=5000)
    client.drop_database(DB)
    db = client[DB]
    report: dict[str, Any] = {"events": args.events, "audit": args.audit}
    try:
        print(f"loading {args.events} events and {args.audit} audit records ...")
        for i in range(0, args.events, 5000):
            db.events.insert_many(make_events(min(5000, args.events - i), rng, i), ordered=False)
        for i in range(0, args.audit, 5000):
            db.audit_logs.insert_many(make_audit(min(5000, args.audit - i), rng), ordered=False)
        defs = index_definitions(None)  # type: ignore[arg-type]
        ev_old = [m for m in defs["events"] if m.document["name"] not in DAY14_EVENTS | {"dedupe"}]
        ev_new = [m for m in defs["events"] if m.document["name"] in DAY14_EVENTS]
        au_old = [m for m in defs["audit_logs"] if m.document["name"] not in DAY14_AUDIT]
        au_new = [m for m in defs["audit_logs"] if m.document["name"] in DAY14_AUDIT]
        db.events.create_indexes(ev_old)
        db.audit_logs.create_indexes(au_old)
        print("indexes before Day 14:", [i["name"] for i in db.events.list_indexes()])
        base_events, base_audit = measure(db, True), measure(db, False)
        base_insert_e = insert_cost(db, "events", rng, 60_000, True)
        base_insert_a = insert_cost(db, "audit_logs", rng, 30_000, False)
        db.events.create_indexes(ev_new)
        db.audit_logs.create_indexes(au_new)
        print("indexes now:", [i["name"] for i in db.events.list_indexes()])
        cand_events, cand_audit = measure(db, True), measure(db, False)
        cand_insert_e = insert_cost(db, "events", rng, 60_000, True)
        cand_insert_a = insert_cost(db, "audit_logs", rng, 30_000, False)
        sizes = {
            i["name"]: db.command("collstats", "events")["indexSizes"].get(i["name"])
            for i in db.events.list_indexes()
        }
        asizes = db.command("collstats", "audit_logs")["indexSizes"]
        table("EVENTS: before Day 14 vs the Day 14 indexes", base_events, cand_events)
        table("AUDIT: before Day 14 vs the Day 14 indexes", base_audit, cand_audit)
        print(f"\ninsert 60k events: before {base_insert_e:.2f}s, with Day 14 indexes {cand_insert_e:.2f}s "
              f"({cand_insert_e / base_insert_e:.2f}x)")  # fmt: skip
        print(f"insert 30k audit: before {base_insert_a:.2f}s, with Day 14 indexes {cand_insert_a:.2f}s "
              f"({cand_insert_a / base_insert_a:.2f}x)")  # fmt: skip
        print("event index sizes (bytes):", sizes)
        print("audit index sizes (bytes):", asizes)
        report.update(events_before=base_events, events_after=cand_events,
                      audit_before=base_audit, audit_after=cand_audit,
                      insert_events=[base_insert_e, cand_insert_e],
                      insert_audit=[base_insert_a, cand_insert_a],
                      event_index_sizes=sizes, audit_index_sizes=asizes)  # fmt: skip
        Path(args.out).write_text(json.dumps(report, indent=2, default=str))
        print("wrote", args.out)
    finally:
        client.drop_database(DB)
        client.close()


if __name__ == "__main__":
    main()
