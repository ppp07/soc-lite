# ruff: noqa: E501  (the scenario table is kept one scenario per line for review)
"""Day 18: controlled detection scenarios, scored against labels written BEFORE the run.

Each scenario is an actor (an address or an account) with a known intent: benign or hostile. One
detection run (real service, real MongoDB, real rules at their DEFAULT parameters, the synthetic
GeoIP database) processes them all, and every alert is attributed to the actor it concerns.

  true positive   hostile actor that raised its expected alert
  false negative  hostile actor that did not (a few are DESIGNED misses: see ``why``)
  false positive  an alert raised against a benign actor
  true negative   benign actor that raised nothing

These counts describe the scenarios the project authors wrote and nothing else. They are not a
detection rate for real traffic, and no threshold was adjusted to improve them. Set
``SCENARIO_REPORT=/path.json`` to write the full table.
"""

import json
import os
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.db.client import Document, create_client
from app.db.indexes import ALERTS, EVENTS, ensure_indexes
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository, RuleConfigRepository
from app.modules.detection.schemas import RuleUpdate
from app.modules.detection.service import DetectionService, RulesService
from app.modules.events.repository import EventsRepository
from app.modules.geoip import MmdbResolver
from app.modules.users.schemas import Role, UserRecord
from tests.geo_fixture import LONDON_IP, NYC_IP, build_test_db

pytestmark = [pytest.mark.mongo, pytest.mark.anyio]

NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
ADMIN = UserRecord(
    id="507f1f77bcf86cd799439011", email="a@example.com", username="admin",
    password_hash="x", role=Role.ADMIN, is_active=True, created_at=NOW,
)  # fmt: skip
OPT_IN = ("auth.new_country_login", "auth.impossible_travel", "web.server_errors")


def ago(**kw: float) -> datetime:
    return NOW - timedelta(**kw)


def auth(at: datetime, ip: str, outcome: str, user: str) -> Document:
    return {
        "timestamp": at, "ingested_at": NOW, "category": "authentication",
        "action": "ssh_login", "outcome": outcome, "severity": "low", "severity_rank": 1,
        "description": "synthetic", "source_ip": ip, "destination_ip": None,
        "source_app": "sshd", "metadata": {"username": user}, "raw": "synthetic",
    }  # fmt: skip


def web(at: datetime, ip: str, path: str, status: int, agent: str = "Mozilla/5.0") -> Document:
    return {
        "timestamp": at, "ingested_at": NOW, "category": "web", "action": "http_request",
        "outcome": "failure" if status >= 400 else "success", "severity": "low",
        "severity_rank": 1, "description": "synthetic", "source_ip": ip, "destination_ip": None,
        "source_app": "nginx",
        "metadata": {"method": "GET", "path": path, "status_code": status, "user_agent": agent},
        "raw": "synthetic",
    }  # fmt: skip


@dataclass
class Scenario:
    name: str
    actor: str  # an IP address (alerts are attributed through entities.ips)
    hostile: bool
    events: list[Document]
    expect: set[str] = field(default_factory=set)  # rule keys that SHOULD fire for the actor
    why: str = ""  # for a designed miss or a deliberate non-alert: the documented reason


def corpus() -> list[Scenario]:
    s: list[Scenario] = []
    # --- benign -------------------------------------------------------------------------------
    s.append(Scenario("normal logins", "198.51.100.10", False,
        [auth(ago(hours=h), "198.51.100.10", "success", "carol") for h in range(1, 9)]))  # fmt: skip
    s.append(Scenario("typo burst then success", "198.51.100.11", False,
        [*[auth(ago(minutes=30, seconds=-i * 5), "198.51.100.11", "failure", "dave") for i in range(3)],
         auth(ago(minutes=29), "198.51.100.11", "success", "dave")],
        why="three mistyped passwords then success is ordinary"))  # fmt: skip
    s.append(Scenario("normal browsing", "192.0.2.20", False,
        [web(ago(minutes=20, seconds=-i), "192.0.2.20", f"/shop/{i}", 200) for i in range(30)]))  # fmt: skip
    s.append(Scenario("one broken asset retried", "192.0.2.21", False,
        [web(ago(minutes=15, seconds=-i), "192.0.2.21", "/static/missing.png", 404) for i in range(60)],
        why="many 404s for ONE path is a broken page, not a scan (min_distinct_paths)"))  # fmt: skip
    s.append(Scenario("two stray 500 responses", "192.0.2.22", False,
        [web(ago(minutes=10), "192.0.2.22", "/checkout", 500), web(ago(minutes=9), "192.0.2.22", "/checkout", 502)]))  # fmt: skip
    # --- hostile, expected to be caught ----------------------------------------------------------
    s.append(Scenario("repeated failed logins", "203.0.113.11", True,
        [auth(ago(minutes=20, seconds=-i * 4), "203.0.113.11", "failure", "root") for i in range(8)],
        {"auth.repeated_failed_login"}))  # fmt: skip
    s.append(Scenario("brute force then success", "203.0.113.12", True,
        [*[auth(ago(minutes=12, seconds=-i * 2), "203.0.113.12", "failure", "root") for i in range(25)],
         auth(ago(minutes=10), "203.0.113.12", "success", "root")],
        {"auth.brute_force", "auth.success_after_failures"}))  # fmt: skip
    s.append(Scenario("new-country login", NYC_IP, True,
        [*[auth(ago(days=d), LONDON_IP, "success", "erin") for d in range(1, 7)],
         auth(ago(minutes=3), NYC_IP, "success", "erin")],
        {"auth.new_country_login"}))  # fmt: skip
    s.append(Scenario("impossible travel", "202.196.224.5", True,
        [auth(ago(minutes=50), "88.1.1.1", "success", "frank"), auth(ago(minutes=5), "202.196.224.5", "success", "frank")],
        {"auth.impossible_travel"}))  # fmt: skip
    s.append(Scenario("suspicious http requests", "203.0.113.13", True,
        [web(ago(minutes=8, seconds=-i), "203.0.113.13", p, 404, "sqlmap/1.7")
         for i, p in enumerate(["/.env", "/wp-login.php", "/phpmyadmin/", "/../../etc/passwd", "/.git/config"])],
        {"web.suspicious_requests"}))  # fmt: skip
    s.append(Scenario("not-found scan across 30 paths", "203.0.113.14", True,
        [web(ago(minutes=7, seconds=-i), "203.0.113.14", f"/scan/{i}", 404) for i in range(30)],
        {"web.not_found_scan"}))  # fmt: skip
    s.append(Scenario("server error flood", "203.0.113.15", True,
        [web(ago(minutes=6, seconds=-i), "203.0.113.15", f"/api/{i % 5}", 500) for i in range(30)],
        {"web.server_errors"}))  # fmt: skip
    # --- hostile, DESIGNED misses (documented limits; thresholds are not tuned to catch them) --------
    s.append(Scenario("two suspicious requests", "203.0.113.16", True,
        [web(ago(minutes=5), "203.0.113.16", "/.env", 404, "sqlmap/1.7"), web(ago(minutes=4), "203.0.113.16", "/.git/config", 404)],
        why="web.suspicious_requests needs 3 matching requests in its window"))  # fmt: skip
    s.append(Scenario("nine-path scan", "203.0.113.17", True,
        [web(ago(minutes=5, seconds=-i), "203.0.113.17", f"/probe/{i}", 404) for i in range(9)],
        why="web.not_found_scan needs min_distinct_paths=10 (documented in day13-nginx-lab.md)"))  # fmt: skip
    s.append(Scenario("four failures then stop", "203.0.113.18", True,
        [auth(ago(minutes=9, seconds=-i * 3), "203.0.113.18", "failure", "root") for i in range(4)],
        why="below the repeated-failure threshold; an attacker who stays under it is not caught"))  # fmt: skip
    return s


@pytest.fixture
async def database(
    db_settings: Settings,
) -> AsyncIterator[tuple[AsyncDatabase[Document], Settings]]:
    client = create_client(db_settings)
    try:
        database = client[db_settings.mongodb_db]
        await ensure_indexes(database, db_settings)
        yield database, db_settings
    finally:
        await client.close()


async def test_labelled_scenarios_at_default_thresholds(
    database: tuple[AsyncDatabase[Document], Settings], tmp_path: Path
) -> None:
    db, settings = database
    rules = RulesService(RuleConfigRepository(db), AuditService(AuditRepository(db)))
    for key in OPT_IN:
        await rules.update_rule(
            key, RuleUpdate(enabled=True), actor=ADMIN, ip=None, request_id=None
        )
    scenarios = corpus()
    await db[EVENTS].insert_many([e for sc in scenarios for e in sc.events])
    resolver = MmdbResolver(build_test_db(tmp_path / "t.mmdb"))
    service = DetectionService(
        settings, EventsRepository(db), AlertsRepository(db), rules, resolver
    )
    summary = await service.run(NOW)
    assert summary.rule_errors == 0
    assert summary.detection_errors == 0

    fired: dict[str, set[str]] = {}
    alerts: list[Any] = await db[ALERTS].find({}).to_list(None)
    for alert in alerts:
        for ip in alert["entities"]["ips"]:
            fired.setdefault(str(ip), set()).add(str(alert["rule_key"]))

    rows: list[dict[str, Any]] = []
    tp = fn = fp = tn = 0
    for sc in scenarios:
        got = fired.get(sc.actor, set())
        if sc.hostile and sc.expect:
            outcome = "true_positive" if sc.expect <= got else "false_negative"
        elif sc.hostile:
            outcome = "false_negative" if not got else "true_positive"  # designed miss
        else:
            outcome = "false_positive" if got else "true_negative"
        tp += outcome == "true_positive"
        fn += outcome == "false_negative"
        fp += outcome == "false_positive"
        tn += outcome == "true_negative"
        rows.append({
            "scenario": sc.name, "hostile": sc.hostile, "expected": sorted(sc.expect),
            "fired": sorted(got), "outcome": outcome, "designed_miss": sc.hostile and not sc.expect,
            "why": sc.why,
        })  # fmt: skip

    report = {
        "data_kind": "synthetic_controlled_scenarios",
        "notice": "Scenarios written by the project authors; not a real-world detection rate.",
        "counts": {
            "true_positive": tp,
            "false_negative": fn,
            "false_positive": fp,
            "true_negative": tn,
        },
        "rows": rows,
    }
    if path := os.environ.get("SCENARIO_REPORT"):
        Path(path).write_text(json.dumps(report, indent=2) + "\n")

    # Expected (hostile, with an expectation) scenarios were all caught; benign ones were quiet; the
    # designed misses are exactly the designed misses. Any other result is a finding, not a retune.
    unexpected = [
        r
        for r in rows
        if r["outcome"] in ("false_positive",)
        or (r["hostile"] and r["expected"] and r["outcome"] != "true_positive")
    ]
    assert unexpected == [], json.dumps(unexpected, indent=2)
    designed = [r for r in rows if r["designed_miss"]]
    assert all(r["outcome"] == "false_negative" for r in designed), designed
    assert fp == 0
