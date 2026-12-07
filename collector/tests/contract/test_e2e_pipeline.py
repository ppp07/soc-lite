# ruff: noqa: F811  (the imported `live` fixture is requested by parameter name)
"""Day 18: the whole security-event lifecycle, with nothing mocked between the log line and the audit
trail.

    real log lines (Linux auth, nginx access)
      -> the real collector pipeline (tailer, parser, mapper, sender, checkpoint)
      -> the REAL backend app (ingest router, auth, validation, MongoDB unique index)
      -> detection run (all registered rules, optional offline GeoIP)
      -> alerts -> on-demand correlation -> incident
      -> simulated response playbook: request, four-eyes approval, run
      -> incident history and the audit trail

All traffic is synthetic and controlled; addresses are documentation ranges (RFC 5737) and the
GeoIP database is the backend's invented test database. The backend runs in-process through
Starlette's TestClient against a throwaway MongoDB; nothing touches the Compose stack. The numbers
asserted here describe THIS dataset only; they are not detection accuracy for real traffic.

    TEST_MONGODB_URI=mongodb://127.0.0.1:27018 PYTHONPATH=src:../backend \
      uv run --project ../backend pytest tests/contract/test_e2e_pipeline.py
"""

import importlib
import importlib.util
from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from soc_collector.metrics import Counter
from soc_collector.parsers import WebAccessParser
from tests.contract.test_delivery_contract import API, Live, live  # noqa: F401
from tests.delivery_support import Harness, SimulatedCrash

BACKEND_TESTS = Path(__file__).resolve().parents[3] / "backend" / "tests"
ATTACKER = "203.0.113.50"
BENIGN_AUTH = "198.51.100.20"
BENIGN_WEB = "192.0.2.55"
ONE_OFF_FAILURE = "198.51.100.77"


def _geo_fixture() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "e2e_geo_fixture", BACKEND_TESTS / "geo_fixture.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ssh(ts: datetime, pid: int, text: str) -> str:
    return f"{ts.replace(microsecond=0).isoformat()} host sshd[{pid}]: {text}"


def auth_log(now: datetime, geo: ModuleType) -> list[str]:
    """Normal use, one stray failure, a brute force that succeeds, and a traveller."""
    lines: list[str] = []
    pid = 100
    # Normal: carol logs in a few times from her usual address.
    for minutes in (50, 40, 30):
        pid += 1
        lines.append(
            _ssh(
                now - timedelta(minutes=minutes),
                pid,
                f"Accepted password for carol from {BENIGN_AUTH} port 50000 ssh2",
            )
        )
    # A single mistyped password is not an attack.
    lines.append(
        _ssh(
            now - timedelta(minutes=25),
            150,
            f"Failed password for bob from {ONE_OFF_FAILURE} port 50001 ssh2",
        )
    )
    # Account history for alice: six days of logins from London (the geo baseline).
    for day in range(1, 7):
        pid += 1
        lines.append(
            _ssh(
                now - timedelta(days=day),
                pid,
                f"Accepted password for alice from {geo.LONDON_IP} port 50002 ssh2",
            )
        )
    # A brute force from the attacker that finally works.
    for i in range(25):
        lines.append(
            _ssh(
                now - timedelta(minutes=8, seconds=-2 * i),
                200 + i,
                f"Failed password for root from {ATTACKER} port {40000 + i} ssh2",
            )
        )
    lines.append(
        _ssh(
            now - timedelta(minutes=6),
            300,
            f"Accepted password for root from {ATTACKER} port 41000 ssh2",
        )
    )
    # Alice was in London forty minutes ago...
    lines.append(
        _ssh(
            now - timedelta(minutes=40),
            299,
            f"Accepted password for alice from {geo.LONDON_IP} port 50004 ssh2",
        )
    )
    # Alice, apparently, five minutes ago, logs in from New York.
    lines.append(
        _ssh(
            now - timedelta(minutes=5),
            301,
            f"Accepted password for alice from {geo.NYC_IP} port 50003 ssh2",
        )
    )
    return sorted(lines)


def _web(ts: datetime, ip: str, request: str, status: int, agent: str = "Mozilla/5.0") -> str:
    stamp = ts.replace(microsecond=0).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "{request}" {status} 10 "-" "{agent}"'


def web_log(now: datetime) -> list[str]:
    lines: list[str] = []
    # The same attacker walks the site: 40 different missing paths, then probes.
    for i in range(40):
        lines.append(
            _web(
                now - timedelta(minutes=7, seconds=-i), ATTACKER, f"GET /scan/path{i} HTTP/1.1", 404
            )
        )
    lines.append(
        _web(
            now - timedelta(minutes=6),
            ATTACKER,
            "GET /../../etc/passwd HTTP/1.1",
            400,
            "sqlmap/1.7",
        )
    )
    lines.append(
        _web(now - timedelta(minutes=6), ATTACKER, "GET /.env HTTP/1.1", 404, "sqlmap/1.7")
    )
    for probe in ("/wp-login.php", "/phpmyadmin/"):  # the rule's first tier is 3 matching requests
        lines.append(
            _web(now - timedelta(minutes=6), ATTACKER, f"GET {probe} HTTP/1.1", 404, "sqlmap/1.7")
        )
    # A normal visitor: successes (not emitted by default) and a single 404.
    for i in range(10):
        lines.append(
            _web(
                now - timedelta(minutes=20, seconds=-i), BENIGN_WEB, f"GET /shop/{i} HTTP/1.1", 200
            )
        )
    lines.append(_web(now - timedelta(minutes=19), BENIGN_WEB, "GET /old-page HTTP/1.1", 404))
    return sorted(lines, key=lambda s: s)


class Collectors:
    """Two real collector pipelines (auth and nginx) delivering to the same backend."""

    def __init__(self, tmp_path: Path, env: Live, key: str, auth_batch: int = 50) -> None:
        (tmp_path / "auth").mkdir()
        (tmp_path / "web").mkdir()
        self.auth = Harness(
            tmp_path / "auth", api_key=key, transport=env.transport, batch_size=auth_batch
        )
        self.web = Harness(
            tmp_path / "web",
            api_key=key,
            transport=env.transport,
            batch_size=50,
            parser=WebAccessParser(clock=lambda: datetime.now(UTC)),
        )

    def deliver(self, auth: list[str], web: list[str]) -> None:
        self.auth.rig.write_lines(*auth)
        self.web.rig.write_lines(*web)
        self.auth.run_until_idle()
        self.web.run_until_idle()


def login_as(env: Live, username: str, role: str) -> dict[str, str]:
    """A second person with their own account (the API has no public registration)."""
    security = importlib.import_module("app.core.security")
    password = "correct horse battery staple"
    with env.backend.pymongo.MongoClient(env.uri) as mongo:
        mongo[env.db_name].users.insert_one(
            {
                "email": f"{username}@example.com",
                "username": username,
                "password_hash": security.hash_password(password),
                "role": role,
                "is_active": True,
                "failed_login_count": 0,
                "locked_until": None,
                "created_at": datetime.now(UTC),
                "last_login_at": None,
            }
        )
    r = env.client.post(f"{API}/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def run_detection(env: Live) -> dict[str, Any]:
    r = env.client.post(f"{API}/detection/run", headers=env.admin)
    assert r.status_code == 200, r.text
    summary: dict[str, Any] = r.json()
    return summary


def alerts_by_rule(env: Live) -> dict[str, list[dict[str, Any]]]:
    page = env.client.get(f"{API}/alerts", params={"limit": 200}, headers=env.admin).json()
    out: dict[str, list[dict[str, Any]]] = {}
    for alert in page["items"]:
        out.setdefault(alert["rule_key"], []).append(alert)
    return out


def enable(env: Live, *keys: str) -> None:
    for key in keys:
        r = env.client.patch(f"{API}/rules/{key}", json={"enabled": True}, headers=env.admin)
        assert r.status_code == 200, r.text


def audit_actions(env: Live) -> list[dict[str, Any]]:
    page = env.client.get(f"{API}/audit", params={"limit": 200, "sort": "ts"}, headers=env.admin)
    assert page.status_code == 200, page.text
    items: list[dict[str, Any]] = page.json()["items"]
    return items


GEO = ("auth.new_country_login", "auth.impossible_travel")
TYPE = Callable[..., AbstractContextManager[Live]]


def test_the_full_lifecycle_from_log_line_to_simulated_response_and_audit(
    live: TYPE, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    geo = _geo_fixture()
    db = geo.build_test_db(tmp_path / "geo.mmdb")
    now = datetime.now(UTC)
    with live(geoip_db_path=db) as env:
        key, _ = env.create_key()
        enable(env, *GEO)
        collectors = Collectors(tmp_path, env, key, auth_batch=500)
        auth, web = auth_log(now, geo), web_log(now)

        # 1. collection and ingestion, including a crash after the backend accepted the batch --
        collectors.auth.rig.write_lines(*auth)

        def die(_: object) -> None:
            raise SimulatedCrash

        monkeypatch.setattr(collectors.auth.rig.tailer, "commit", die)
        with pytest.raises(SimulatedCrash):
            collectors.auth.pipeline.step()
        assert len(env.events()) == len(auth)  # stored, but the collector never learned it
        assert collectors.auth.checkpoint_offset() == 0
        collectors.auth.restart()  # a new process: the whole batch is sent again
        collectors.auth.run_until_idle()
        assert len(env.events()) == len(auth)  # still once each (real unique index)
        assert collectors.auth.metrics.value(Counter.EVENTS_DUPLICATE) == len(auth)
        assert collectors.auth.checkpoint_offset() == collectors.auth.line_end(len(auth), auth)

        collectors.web.rig.write_lines(*web)
        collectors.web.run_until_idle()
        # The web collector emits only the 4xx lines by default.
        web_emitted = sum(1 for line in web if '" 404 ' in line or '" 400 ' in line)
        assert collectors.web.metrics.value(Counter.EVENTS_SENT) == web_emitted
        assert len(env.events()) == len(auth) + web_emitted

        # 2. detection with GeoIP -----------------------------------------------------------
        summary = run_detection(env)
        assert summary["rule_errors"] == 0
        assert summary["detection_errors"] == 0
        assert summary["rules_skipped"] == []
        found = alerts_by_rule(env)
        assert {
            "auth.brute_force",
            "auth.success_after_failures",
            "web.not_found_scan",
            "web.suspicious_requests",
            "auth.impossible_travel",
        } <= set(found), sorted(found)
        for rule in ("auth.brute_force", "web.not_found_scan", "web.suspicious_requests"):
            assert all(ATTACKER in a["entities"]["ips"] for a in found[rule])
        for alert_list in found.values():  # the benign sources raised nothing
            for alert in alert_list:
                ips = set(alert["entities"]["ips"])
                assert not ips & {BENIGN_AUTH, BENIGN_WEB, ONE_OFF_FAILURE}
        travel_id = found["auth.impossible_travel"][0]["id"]
        travel = env.client.get(f"{API}/alerts/{travel_id}", headers=env.admin).json()
        assert travel["details"]["from_country"] == "GB"
        assert travel["details"]["to_country"] == "US"

        # a second run over the same evidence creates nothing new (alert deduplication)
        assert run_detection(env)["alerts_created"] == 0

        # 3. correlation and the incident ----------------------------------------------------
        corr = env.client.post(f"{API}/incidents/correlate", headers=env.admin)
        assert corr.status_code == 200, corr.text
        assert corr.json()["errors"] == 0
        incidents = env.client.get(f"{API}/incidents", headers=env.admin).json()["items"]
        attacker_incidents = [i for i in incidents if ATTACKER in i["entities"]["ips"]]
        assert len(attacker_incidents) == 1, incidents
        incident = env.client.get(
            f"{API}/incidents/{attacker_incidents[0]['id']}", headers=env.admin
        ).json()
        grouped = {a["rule_key"] for a in incident["alerts"]}
        assert {"auth.brute_force", "web.not_found_scan"} <= grouped  # auth and web, one actor
        assert all(c["method"] == "auto" for c in incident["correlation"])
        # alice's geographic alerts concern other addresses and another actor: not grouped with it
        assert not grouped & set(GEO)
        assert not {a["id"] for a in incident["alerts"]} & {
            a["id"] for rule in GEO for a in found.get(rule, [])
        }
        # correlating again changes nothing
        again = env.client.post(f"{API}/incidents/correlate", headers=env.admin).json()
        assert again["incidents_created"] == 0
        assert again["alerts_attached"] == 0

        # 4. a simulated playbook: request, four-eyes approval, run --------------------------
        analyst = login_as(env, "ann", "analyst")
        playbook = env.client.post(
            f"{API}/response/playbooks",
            headers=env.admin,
            json={
                "name": "Contain a brute-force source",
                "severities": ["info", "low", "medium", "high", "critical"],
                "steps": [
                    {"id": "evidence", "action": "collect_evidence"},
                    {"id": "block", "action": "block_ip", "depends_on": ["evidence"],
                     "condition": {"type": "has_ips"}},
                    {"id": "notify", "action": "notify_analyst", "depends_on": ["evidence"]},
                ],
            },
        )  # fmt: skip
        assert playbook.status_code == 201, playbook.text
        launched = env.client.post(
            f"{API}/response/incidents/{incident['id']}/executions",
            json={"playbook_id": playbook.json()["id"]},
            headers=analyst,
        )
        assert launched.status_code == 201, launched.text
        ex_id = launched.json()["id"]
        assert launched.json()["status"] == "pending_approval"
        # the requester cannot approve; an administrator (a different person) can
        denied = env.client.post(
            f"{API}/response/executions/{ex_id}/approve", json={}, headers=analyst
        )
        assert denied.status_code == 403
        approved = env.client.post(
            f"{API}/response/executions/{ex_id}/approve", json={}, headers=env.admin
        )
        assert approved.status_code == 200, approved.text
        done = env.client.post(
            f"{API}/response/executions/{ex_id}/run", json={}, headers=analyst
        ).json()
        assert done["status"] == "completed", done
        assert done["simulated"] is True
        assert done["real_world_effect"] == "none"
        for step in done["steps"]:
            assert step["result"]["simulated"] is True
            assert step["result"]["real_world_effect"] == "none"
        blocked = {e["ip"]: e["outcome"] for e in done["steps"][1]["result"]["entries"]}
        assert blocked == {ATTACKER: "would_block"}

        # 5. incident history and the audit trail ----------------------------------------------
        timeline = env.client.get(
            f"{API}/incidents/{incident['id']}/timeline", headers=env.admin
        ).json()
        kinds = {e["kind"] for e in timeline["items"]}
        assert {"response_requested", "response_approved", "response_finished"} <= kinds
        actions = [a["action"] for a in audit_actions(env)]
        for expected in (
            "apikey.create", "rule.enable", "detection.run", "incident.correlate",
            "incident.auto_create", "playbook.create", "response.request",
            "response.approve", "response.run", "response.finish", "authz.denied",
        ):  # fmt: skip
            assert expected in actions, (expected, sorted(set(actions)))
        # the alert records were not edited by the response
        after = alerts_by_rule(env)
        assert {k: [a["status"] for a in v] for k, v in after.items()} == {
            k: [a["status"] for a in v] for k, v in found.items()
        }


def test_without_a_geoip_database_the_geo_rules_report_it_and_everything_else_still_works(
    live: TYPE, tmp_path: Path
) -> None:
    geo = _geo_fixture()
    now = datetime.now(UTC)
    with live() as env:  # no SOC_GEOIP_DB_PATH
        key, _ = env.create_key()
        enable(env, *GEO)  # an operator switches them on without having supplied a database
        collectors = Collectors(tmp_path, env, key, auth_batch=500)
        collectors.deliver(auth_log(now, geo), web_log(now))
        summary = run_detection(env)
        assert summary["rule_errors"] == 0
        assert summary["detection_errors"] == 0
        skipped = {r["rule_key"] for r in summary["rules_skipped"]}
        assert skipped == set(GEO)  # reported, not silently ignored and not a crash
        found = alerts_by_rule(env)
        assert not set(GEO) & set(found)
        # the IP-based rules are unaffected
        assert {"auth.brute_force", "web.not_found_scan", "web.suspicious_requests"} <= set(found)
