"""Day 19 scenarios A-F, run against the live Day 19 lab (``python -m tests.lab.day19 run``).

Every scenario drives REAL activity (real sshd/sudo/PAM sessions, real nginx requests) through the
REAL collector to the REAL backend, then checks the outcome through the backend's own API. A check
passes only when it was computed from an observed result; nothing is asserted from memory. When a
check fails the scenario is recorded as failed with the observed value: thresholds are never
adjusted to make a demonstration succeed.

Evidence is written to ``docs/day19-evidence/evidence.json``. It holds identifiers, timestamps,
statuses and trimmed API responses, and never a password, token or API key.

The one synthetic input is scenario D: GeoIP needs public source addresses, which a private lab
network cannot produce, so two SSH log lines are written through the target's real syslog daemon
(``logger``) and the real collector ships them. They are labelled as injected, the addresses are
only lookup keys into a synthetic database whose places are invented, and no address is ever sent
to any lookup service.
"""

import argparse
import json
import secrets
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from tests.lab import day19, web_scenario
from tests.lab.labctl import REPO
from tests.lab.labkit.dockerctl import LABEL
from tests.lab.labkit.env import ATTACKER, BACKEND, CLIENT, NGINX_UBUNTU, UBUNTU, Lab
from tests.lab.labkit.target import Target
from tests.lab.labkit.web import WebTarget
from tests.lab.labkit.webtraffic import Traffic

EVIDENCE_DIR = REPO / "docs" / "day19-evidence"
LONDON_IP = "81.2.69.10"  # lookup keys into a SYNTHETIC database; the places are invented
TOKYO_IP = "202.196.224.5"
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
BURST = 24  # failed SSH logins: the lab's standard "enough for auth.brute_force" (>= 20)


@dataclass
class Scenario:
    key: str
    title: str
    checks: list[dict[str, Any]] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    error: str | None = None

    def check(self, name: str, ok: bool, observed: Any, expected: Any = None) -> bool:
        self.checks.append(
            {"check": name, "ok": bool(ok), "observed": observed, "expected": expected}
        )
        return bool(ok)

    @property
    def verdict(self) -> str:
        if self.error:
            return "error"
        return "passed" if self.checks and all(c["ok"] for c in self.checks) else "failed"


@dataclass
class Env:
    lab: Lab
    auth: Target
    web: WebTarget
    users: dict[str, dict[str, str]]
    attacker_ip: str = ""
    attacker2_ip: str = ""
    client_ip: str = ""
    tokens: dict[str, str] = field(default_factory=dict)
    shared: dict[str, Any] = field(default_factory=dict)


# --- helpers ---------------------------------------------------------------------------------------


def api(
    env: Env, method: str, path: str, *, who: str | None = None, body: Any = None
) -> tuple[int, Any]:
    """One API call; ``who`` is a demo user (default: the lab admin). Returns (status, json|text)."""
    if who is None:
        reply = env.lab.api(method, path, body=body)
    else:
        if who not in env.tokens:
            login = env.lab.api(
                "POST",
                "/auth/login",
                body={"username": who, "password": env.users[who]["password"]},
                admin=False,
            )
            if login.status != 200:
                msg = f"login as {who} failed: HTTP {login.status}"
                raise RuntimeError(msg)
            env.tokens[who] = str(login.json()["access_token"])
        reply = env.lab.api(
            method, path, body=body, admin=False,
            headers={"Authorization": f"Bearer {env.tokens[who]}"},
        )  # fmt: skip
    try:
        return reply.status, reply.json()
    except ValueError:
        return reply.status, reply.body[:300]


def wait_until(predicate: Callable[[], Any], timeout: float = 90.0, interval: float = 1.0) -> Any:
    deadline = time.monotonic() + timeout
    value: Any = None
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return value


def events_from(env: Env, ip: str, **match: str) -> list[dict[str, Any]]:
    return [
        e
        for e in env.lab.events()
        if e.get("source_ip") == ip and all(e.get(k) == v for k, v in match.items())
    ]


def trim_event(e: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "id",
        "timestamp",
        "category",
        "action",
        "outcome",
        "severity",
        "source_ip",
        "source_app",
    )
    out = {k: e.get(k) for k in keys}
    meta = e.get("metadata") or {}
    out["metadata"] = {k: meta[k] for k in ("username", "method", "path", "status_code", "user_agent") if k in meta}  # fmt: skip
    return out


def run_detection(env: Env) -> dict[str, Any]:
    status, body = api(env, "POST", "/detection/run")
    if status != 200:
        msg = f"detection run failed: HTTP {status} {body}"
        raise RuntimeError(msg)
    keep = ("rules_evaluated", "rule_errors", "events_evaluated", "alerts_created", "alerts_updated",
            "alerts_unchanged", "rules_skipped", "detection_errors")  # fmt: skip
    return {k: body.get(k) for k in keep}


def all_alerts(env: Env) -> list[dict[str, Any]]:
    """Every alert with its detail (entities, evidence ids, incident link)."""
    out: list[dict[str, Any]] = []
    cursor: str | None = None
    while True:
        status, page = api(env, "GET", f"/alerts?limit=100{'&cursor=' + cursor if cursor else ''}")
        if status != 200:
            msg = f"alerts list failed: HTTP {status}"
            raise RuntimeError(msg)
        for item in page["items"]:
            s2, detail = api(env, "GET", f"/alerts/{item['id']}")
            if s2 == 200:
                out.append(detail)
        cursor = page.get("next_cursor")
        if not cursor:
            return out


def alert_row(a: dict[str, Any]) -> dict[str, Any]:
    ents = a.get("entities") or {}
    return {
        "id": a["id"], "rule_key": a["rule_key"], "severity": a["severity"], "status": a["status"],
        "title": a["title"], "ips": ents.get("ips", []), "users": ents.get("users", []),
        "first_seen": a.get("first_seen"), "last_seen": a.get("last_seen"),
        "evidence_event_ids": [e["id"] for e in a.get("evidence", [])][:20],
        "incident": (a.get("incident") or {}).get("reference") if a.get("incident") else None,
    }  # fmt: skip


def alerts_for_ip(env: Env, ip: str) -> list[dict[str, Any]]:
    return [alert_row(a) for a in all_alerts(env) if ip in (a.get("entities") or {}).get("ips", [])]


def web_traffic(env: Env, source: str) -> Traffic:
    return Traffic(
        client=source,
        target_host={"4": env.web.ip()},
        sources={"4": env.web.ip(source)},
    )


def wait_for_events(
    env: Env, ip: str, at_least: int, timeout: float = 90.0, **match: str
) -> list[dict[str, Any]]:
    result = wait_until(
        lambda: evs if len(evs := events_from(env, ip, **match)) >= at_least else None, timeout
    )
    return result if result else events_from(env, ip, **match)


# --- scenario A: normal activity -------------------------------------------------------------------


def scenario_a(env: Env, sc: Scenario) -> None:
    tag = secrets.token_hex(3)
    dana = env.auth.add_user(f"dana{tag}", sudo=True)
    ssh = [env.auth.ssh(dana.name, dana.password, "id", source=CLIENT) for _ in range(2)]
    sudo = [env.auth.sudo(dana.name, [dana.password], "id") for _ in range(2)]
    sc.check(
        "two ordinary SSH password logins succeeded",
        all(s["exit"] == 0 for s in ssh),
        [s["exit"] for s in ssh],
        0,
    )
    sc.check(
        "two ordinary sudo commands succeeded",
        all("uid=0" in s["tail"] for s in sudo),
        "uid=0 seen",
        "uid=0",
    )

    tr = web_traffic(env, CLIENT)
    web_scenario.plan_normal(tr)
    tr.get("missing_page", "/old-page.html")  # one ordinary 404, as any site has
    tr.run(env.lab)
    statuses = [s.status for s in tr.sent]
    errors = [s for s in tr.sent if s.status is not None and s.status >= 400]
    sc.data["http_requests_sent"] = len(tr.sent)
    sc.data["http_status_histogram"] = {
        str(k): statuses.count(k) for k in sorted({s for s in statuses if s})
    }

    ssh_events = wait_for_events(env, env.client_ip, 2, action="ssh_login", outcome="success")
    sc.check(
        "the collector delivered both successful SSH logins",
        len(ssh_events) >= 2,
        len(ssh_events),
        ">= 2",
    )
    sudo_events = (
        wait_until(
            lambda: (
                [
                    e
                    for e in env.lab.events(source_app="sudo")
                    if dana.name in json.dumps(e.get("metadata") or {})
                ]
                or None
            ),
            45,
        )
        or []
    )
    sc.check(
        "the collector delivered the sudo activity", len(sudo_events) >= 1, len(sudo_events), ">= 1"
    )
    web_events = (
        wait_for_events(env, env.client_ip, len(errors), source_app="nginx", timeout=60)
        if errors
        else []
    )
    # The collector's DEFAULT policy (web.emit = "errors") publishes only status >= 400: ordinary 200s
    # and redirects are, by design, not sent. So the expected event count is exactly the error count.
    sc.check(
        "the backend holds exactly the error responses (default emit policy), not the ordinary ones",
        len(web_events) == len(errors),
        {"events": len(web_events), "requests_with_status_ge_400": len(errors)},
    )

    time.sleep(2)
    summary = run_detection(env)
    alerts = all_alerts(env)
    sc.data["detection_run"] = summary
    sc.check(
        "detection ran without rule errors", summary["rule_errors"] == 0, summary["rule_errors"], 0
    )
    sc.check(
        "normal activity raised no alert at all",
        len(alerts) == 0,
        [alert_row(a) for a in alerts],
        [],
    )
    sc.data["events"] = [trim_event(e) for e in (ssh_events + sudo_events + web_events)]
    sc.data["actors"] = {"benign_client": env.client_ip, "benign_user": dana.name}
    sc.notes.append(
        "Ordinary 200/302 responses are not emitted by the collector's default policy; that is a design choice, not a gap in this check."
    )


# --- scenario B: authentication attacks ------------------------------------------------------------


def scenario_b(env: Env, sc: Scenario) -> None:
    tag = secrets.token_hex(3)
    victim = env.auth.add_user(f"victim{tag}")
    env.shared["victim"] = {"name": victim.name, "password": victim.password}
    with ThreadPoolExecutor(max_workers=4) as pool:
        attempts = list(pool.map(lambda i: env.auth.ssh(victim.name, f"bad-{i}"), range(BURST)))
    sc.check(
        "every guessed password was refused by sshd",
        all(a["exit"] != 0 for a in attempts),
        sum(a["exit"] != 0 for a in attempts),
        BURST,
    )
    failures = wait_for_events(env, env.attacker_ip, BURST, action="ssh_login", outcome="failure")
    sc.check(
        "the backend holds the failed-login events",
        len(failures) >= BURST,
        len(failures),
        f">= {BURST}",
    )
    first = run_detection(env)
    after_fail = {a["rule_key"] for a in alerts_for_ip(env, env.attacker_ip)}
    sc.check(
        "repeated failures raised auth.repeated_failed_login",
        "auth.repeated_failed_login" in after_fail,
        sorted(after_fail),
    )
    sc.check(
        "a burst of >= 20 failures raised auth.brute_force",
        "auth.brute_force" in after_fail,
        sorted(after_fail),
    )

    ok = env.auth.ssh(victim.name, victim.password, "id")
    sc.check("the attacker then logged in with the right password", ok["exit"] == 0, ok["exit"], 0)
    wait_for_events(env, env.attacker_ip, 1, action="ssh_login", outcome="success")
    # A suspicious pattern after compromise: probing other account names, then sudo guesses.
    for name in ("admin", "oracle", "postgres", "ubuntu", "git", "test"):
        env.auth.ssh(f"{name}{tag}x", "whatever")
    env.auth.sudo(victim.name, ["g1", "g2", "g3"], "id")
    time.sleep(3)
    second = run_detection(env)
    rows = alerts_for_ip(env, env.attacker_ip)
    keys = {r["rule_key"] for r in rows}
    sc.check(
        "a success after many failures raised auth.success_after_failures",
        "auth.success_after_failures" in keys,
        sorted(keys),
    )
    invalid = events_from(env, env.attacker_ip, action="ssh_invalid_user")
    sc.check(
        "probing of non-existent accounts produced ssh_invalid_user events",
        len(invalid) >= 1,
        len(invalid),
        ">= 1",
    )
    sc.check(
        "detection ran without rule errors",
        first["rule_errors"] == 0 and second["rule_errors"] == 0,
        [first["rule_errors"], second["rule_errors"]],
        [0, 0],
    )
    sc.data.update(
        attacker_ip=env.attacker_ip, victim=victim.name, detection_runs=[first, second], alerts=rows,
        events_sample=[trim_event(e) for e in (failures[:3] + invalid[:2])],
        counts={"failed_login_events": len(failures), "invalid_user_events": len(invalid)},
    )  # fmt: skip


# --- scenario C: web attacks -----------------------------------------------------------------------


def scenario_c(env: Env, sc: Scenario) -> None:
    status, rule = api(env, "PATCH", "/rules/web.server_errors", body={"enabled": True})
    sc.check(
        "the opt-in rule web.server_errors was enabled through the admin API (a switch, not a threshold)",
        status == 200,
        status,
        200,
    )
    sc.data["rule_enabled"] = {
        "web.server_errors": rule.get("enabled") if isinstance(rule, dict) else None
    }

    tr = web_traffic(env, ATTACKER)
    web_scenario.plan_attack(tr)
    web_scenario.plan_scan(tr, 30)
    tr.run(env.lab)
    tr2 = web_traffic(env, day19.ATTACKER2)
    web_scenario.plan_server_errors(tr2, 25)
    tr2.run(env.lab)
    sc.data["attacker_status_histogram"] = {
        str(k): [s.status for s in tr.sent].count(k)
        for k in sorted({s.status for s in tr.sent if s.status})
    }
    sc.data["server_error_statuses"] = sorted({s.status for s in tr2.sent if s.status})
    sc.check(
        "the lab nginx really answered the server-error requests with 5xx",
        all((s.status or 0) >= 500 for s in tr2.sent),
        sc.data["server_error_statuses"],
        ">= 500",
    )

    a_events = wait_for_events(env, env.attacker_ip, 40, source_app="nginx")
    b_events = wait_for_events(env, env.attacker2_ip, 25, source_app="nginx")
    sc.check(
        "the backend holds the attacker's web events", len(a_events) >= 40, len(a_events), ">= 40"
    )
    sc.check(
        "the backend holds the server-error events", len(b_events) >= 25, len(b_events), ">= 25"
    )
    summary = run_detection(env)
    rows = alerts_for_ip(env, env.attacker_ip)
    keys = {r["rule_key"] for r in rows}
    rows2 = alerts_for_ip(env, env.attacker2_ip)
    keys2 = {r["rule_key"] for r in rows2}
    sc.check(
        "suspicious requests (traversal, secrets, probes, scanner agents) raised web.suspicious_requests",
        "web.suspicious_requests" in keys,
        sorted(keys),
    )
    sc.check(
        "30 distinct missing paths raised web.not_found_scan",
        "web.not_found_scan" in keys,
        sorted(keys),
    )
    sc.check(
        "25 server errors raised web.server_errors", "web.server_errors" in keys2, sorted(keys2)
    )
    sc.check(
        "detection ran without rule errors", summary["rule_errors"] == 0, summary["rule_errors"], 0
    )
    sc.data.update(
        detection_run=summary, attacker_ip=env.attacker_ip, attacker2_ip=env.attacker2_ip,
        alerts_attacker=[r for r in rows if r["rule_key"].startswith("web.")], alerts_attacker2=rows2,
        events_sample=[trim_event(e) for e in (a_events[:3] + b_events[:2])],
        counts={"attacker_web_events": len(a_events), "server_error_events": len(b_events)},
    )  # fmt: skip


# --- scenario D: GeoIP -----------------------------------------------------------------------------


def inject_ssh_line(env: Env, user: str, ip: str, port: int) -> None:
    line = f"Accepted password for {user} from {ip} port {port} ssh2"
    env.auth.sh(f"logger -p authpriv.info -t sshd -i '{line}'")


def scenario_d(env: Env, sc: Scenario) -> None:
    for key in ("auth.impossible_travel", "auth.new_country_login"):
        status, _ = api(env, "PATCH", f"/rules/{key}", body={"enabled": True})
        sc.check(f"opt-in rule {key} enabled through the admin API", status == 200, status, 200)
    before = run_detection(env)
    skipped = json.dumps(before.get("rules_skipped"))
    sc.data["without_database"] = before
    sc.check(
        "with NO GeoIP database both geo rules are reported as skipped, not silently idle",
        "auth.impossible_travel" in skipped and "auth.new_country_login" in skipped,
        before.get("rules_skipped"),
    )

    day19.start_backend(env.lab, geo=True)
    env.lab._token = None
    env.tokens.clear()
    sc.notes.append(
        "The backend container was re-created with a read-only synthetic GeoIP file mounted; MongoDB and its data were not touched."
    )
    tag = secrets.token_hex(3)
    erin, finn = f"erin{tag}", f"finn{tag}"
    inject_ssh_line(env, erin, LONDON_IP, 40022)
    inject_ssh_line(env, finn, LONDON_IP, 40023)
    time.sleep(2)
    inject_ssh_line(env, erin, TOKYO_IP, 40024)
    inject_ssh_line(env, finn, LONDON_IP, 40025)
    got = (
        wait_until(
            lambda: (lambda evs: evs if len(evs) >= 4 else None)(
                [
                    e
                    for e in env.lab.events(action="ssh_login")
                    if e.get("source_ip") in (LONDON_IP, TOKYO_IP)
                ]
            ),
            60,
        )
        or []
    )
    sc.check(
        "the real collector delivered the four injected syslog lines",
        len(got) >= 4,
        len(got),
        ">= 4",
    )
    after = run_detection(env)
    sc.data["with_database"] = after
    sc.check(
        "with the database present neither geo rule is skipped",
        not after.get("rules_skipped"),
        after.get("rules_skipped"),
        [],
    )
    geo_alerts = [a for a in all_alerts(env) if a["rule_key"] == "auth.impossible_travel"]
    erin_alerts = [a for a in geo_alerts if erin in (a.get("entities") or {}).get("users", [])]
    finn_alerts = [a for a in geo_alerts if finn in (a.get("entities") or {}).get("users", [])]
    sc.check(
        "London then Tokyo seconds apart raised auth.impossible_travel for that account",
        len(erin_alerts) == 1,
        len(erin_alerts),
        1,
    )
    sc.check(
        "two logins from the same city raised nothing (negative control)",
        len(finn_alerts) == 0,
        len(finn_alerts),
        0,
    )
    if erin_alerts:
        sc.data["impossible_travel_alert"] = alert_row(erin_alerts[0])
        sc.data["impossible_travel_details"] = erin_alerts[0].get("details")
    sc.data["injected_lines"] = [
        {"user": erin, "ip": LONDON_IP, "claimed_place": "London (synthetic)"},
        {"user": erin, "ip": TOKYO_IP, "claimed_place": "Tokyo (synthetic)"},
        {"user": finn, "ip": LONDON_IP, "claimed_place": "London (synthetic)"},
        {"user": finn, "ip": LONDON_IP, "claimed_place": "London (synthetic)"},
    ]
    sc.data["new_country_login"] = "not demonstrated: it needs about six days of login history for a baseline, which cannot be generated honestly in a one-session lab (covered by backend integration tests with seeded history)"  # fmt: skip
    sc.notes.append("The countries come from a synthetic database with invented places; the public addresses are only lookup keys. This shows the rule logic and the enrichment path, not geographic accuracy. No address was sent to any lookup service (the backend has no such code path).")  # fmt: skip
    sc.notes.append("The four SSH lines were written through the target's real syslog daemon with `logger`; they are NOT real SSH sessions. A private lab network cannot produce public source addresses.")  # fmt: skip


# --- scenario E: incident correlation --------------------------------------------------------------


def scenario_e(env: Env, sc: Scenario) -> None:
    status, summary = api(env, "POST", "/incidents/correlate")
    sc.check("the correlation run succeeded", status == 200, status, 200)
    sc.data["correlation_run"] = summary
    sc.check(
        "the correlation run reported no errors or conflicts",
        isinstance(summary, dict) and summary.get("errors") == 0 and summary.get("conflicts") == 0,
        summary,
    )
    status, page = api(env, "GET", "/incidents?limit=100")
    incidents = page["items"] if status == 200 else []
    mine = [i for i in incidents if env.attacker_ip in (i.get("entities") or {}).get("ips", [])]
    sc.check(
        "the attacker's related alerts formed exactly one incident", len(mine) == 1, len(mine), 1
    )
    alerts = all_alerts(env)
    rows = {a["id"]: alert_row(a) for a in alerts}
    if mine:
        _, detail = api(env, "GET", f"/incidents/{mine[0]['id']}")
        keys = {a["rule_key"] for a in detail["alerts"]}
        sc.check(
            "that incident groups authentication AND web alerts",
            any(k.startswith("auth.") for k in keys) and any(k.startswith("web.") for k in keys),
            sorted(keys),
        )
        sc.check(
            "every grouped alert is the attacker's (shared source IP)",
            all(
                env.attacker_ip in rows[a["id"]]["ips"] for a in detail["alerts"] if a["id"] in rows
            ),
            "all share the IP",
        )
        corr = detail.get("correlation", [])
        sc.check("each auto-grouped alert carries a stored explanation with the shared signal", bool(corr) and all((c["method"] == "auto" and any(sig["type"] == "source_ip" and sig["value"] == env.attacker_ip for sig in c["signals"])) or c["role"] == "seed" for c in corr), [{"role": c["role"], "signals": c["signals"], "gap_seconds": c["gap_seconds"]} for c in corr])  # fmt: skip
        s3, timeline = api(env, "GET", f"/incidents/{mine[0]['id']}/timeline")
        sc.check(
            "the incident timeline records its creation",
            s3 == 200 and bool(timeline.get("items")),
            len(timeline.get("items", [])) if isinstance(timeline, dict) else timeline,
        )
        sc.data["incident"] = {"id": detail["id"], "reference": detail["reference"], "title": detail["title"], "severity": detail["severity"], "priority": detail["priority"], "status": detail["status"], "origin": detail["origin"], "entities": detail["entities"], "alert_count": detail["alert_count"], "alert_rule_keys": sorted(keys)}  # fmt: skip
        sc.data["correlation_explanations"] = corr
        sc.data["timeline"] = timeline.get("items", [])[:10] if isinstance(timeline, dict) else None
        env.shared["incident_id"] = detail["id"]
        env.shared["incident_reference"] = detail["reference"]
        grouped_ids = {a["id"] for a in detail["alerts"]}
    else:
        grouped_ids = set()
    # Unrelated alerts: a different source IP and a different account. Per ADR-0018 an alert alone
    # starts an incident only if it is core and at least `high`; below that it must stay ungrouped.
    unrelated = []
    for a in alerts:
        ips = set((a.get("entities") or {}).get("ips", []))
        if env.attacker_ip in ips:
            continue
        if SEVERITY_ORDER.get(a["severity"], 0) < SEVERITY_ORDER["high"]:
            unrelated.append(alert_row(a))
            sc.check(
                f"the unrelated {a['rule_key']} alert ({a['severity']}) stayed out of the attacker's incident and out of any incident",
                a["id"] not in grouped_ids and not a.get("incident"),
                {"incident_link": a.get("incident")},
            )
    sc.check(
        "at least one unrelated, below-high alert existed to prove separation",
        len(unrelated) >= 1,
        len(unrelated),
        ">= 1",
    )
    sc.data["unrelated_alerts"] = unrelated
    sc.data["all_incidents"] = [{"reference": i["reference"], "severity": i["severity"], "origin": i["origin"], "alert_count": i["alert_count"], "entities": i["entities"]} for i in incidents]  # fmt: skip
    # Idempotence: a second run must not create anything.
    s4, again = api(env, "POST", "/incidents/correlate")
    sc.check(
        "running correlation again created nothing new (idempotent)",
        s4 == 200 and again.get("incidents_created") == 0,
        again,
    )


# --- scenario F: simulated response ----------------------------------------------------------------


def scenario_f(env: Env, sc: Scenario) -> None:
    inc = env.shared.get("incident_id")
    if not inc:
        sc.error = "scenario E produced no incident; run E first"
        return
    seed = env.lab.exec(
        BACKEND,
        ["python", "-m", "app.cli", "seed-playbooks", "--username", "labadmin"],
        check=False,
    )
    sc.data["seed_playbooks"] = (seed.stdout or seed.stderr).strip().splitlines()[-1:]
    status, pbs = api(env, "GET", f"/response/playbooks?applicable_to={inc}")
    applicable = pbs["items"] if status == 200 else []
    names = [p["name"] for p in applicable]
    sc.check(
        "playbooks applicable to this incident were listed", len(applicable) >= 1, names, ">= 1"
    )
    needs_approval = [p for p in applicable if p["requires_approval"]]
    if not needs_approval:
        sc.error = "no applicable playbook requires approval"
        return
    contain = next(
        (p for p in needs_approval if "brute-force" in p["name"].lower()), needs_approval[0]
    )

    s, _ = api(
        env,
        "POST",
        f"/response/incidents/{inc}/executions",
        who="demo-viewer",
        body={"playbook_id": contain["id"]},
    )
    sc.check("a viewer cannot request a run (403)", s == 403, s, 403)
    s, req = api(
        env,
        "POST",
        f"/response/incidents/{inc}/executions",
        who="demo-analyst",
        body={
            "playbook_id": contain["id"],
            "note": "Day 19 demonstration: contain the brute-force source.",
        },
    )
    sc.check("an analyst can request a run (201)", s == 201, s, 201)
    sc.check(
        "the new run waits for approval",
        isinstance(req, dict) and req.get("status") == "pending_approval",
        req.get("status") if isinstance(req, dict) else req,
    )
    exec_id = req["id"]
    s, _ = api(env, "POST", f"/response/executions/{exec_id}/approve", who="demo-analyst", body={})
    sc.check("an analyst cannot approve (403)", s == 403, s, 403)
    s, _ = api(env, "POST", f"/response/executions/{exec_id}/run", who="demo-analyst")
    sc.check("an unapproved run cannot be executed", s in (403, 409), s, "403 or 409")
    s, appr = api(
        env,
        "POST",
        f"/response/executions/{exec_id}/approve",
        who="demo-approver",
        body={"note": "Reviewed; simulation only."},
    )
    sc.check("a different administrator can approve (200)", s == 200, s, 200)
    sc.check(
        "the run is now approved",
        isinstance(appr, dict) and appr.get("status") == "approved",
        appr.get("status") if isinstance(appr, dict) else appr,
    )

    # Four-eyes: an administrator may not approve their own request.
    other = next((p for p in needs_approval if p["id"] != contain["id"]), None)
    if other:
        s, own = api(
            env,
            "POST",
            f"/response/incidents/{inc}/executions",
            who="demo-approver",
            body={"playbook_id": other["id"]},
        )
        sc.check(
            "an administrator can request a second, different playbook (201)", s == 201, s, 201
        )
        if s == 201:
            s2, _ = api(
                env,
                "POST",
                f"/response/executions/{own['id']}/approve",
                who="demo-approver",
                body={},
            )
            sc.check(
                "an administrator cannot approve their own request (four-eyes)",
                s2 in (403, 409),
                s2,
                "403 or 409",
            )
            s3, rej = api(
                env,
                "POST",
                f"/response/executions/{own['id']}/reject",
                who="demo-approver",
                body={"note": "Demonstration of the reject path; not needed."},
            )
            sc.check(
                "a pending request can be rejected with a reason",
                s3 == 200 and rej.get("status") == "rejected",
                rej.get("status") if isinstance(rej, dict) else rej,
            )
            sc.data["rejected_execution_id"] = own["id"]
    else:
        sc.notes.append(
            "only one applicable approval-gated playbook: the four-eyes and reject checks were skipped"
        )

    s, _ = api(env, "POST", f"/response/executions/{exec_id}/run", who="demo-analyst")
    sc.check("the analyst ran the approved execution (200)", s == 200, s, 200)
    s, detail = api(env, "GET", f"/response/executions/{exec_id}", who="demo-viewer")
    sc.check("a viewer can read the finished execution", s == 200, s, 200)
    sc.check(
        "the execution completed",
        detail.get("status") == "completed",
        detail.get("status"),
        "completed",
    )
    steps = detail.get("steps", [])
    done_steps = [st for st in steps if st.get("status") == "completed"]
    sc.check(
        "every step ended completed or skipped-by-condition (none failed)",
        bool(steps)
        and all(st.get("status") in ("completed", "skipped") for st in steps)
        and bool(done_steps),
        [(st.get("id"), st.get("action"), st.get("status")) for st in steps],
    )
    sc.check(
        "the record states simulated=true and real_world_effect=none",
        detail.get("simulated") is True and detail.get("real_world_effect") == "none",
        {
            "simulated": detail.get("simulated"),
            "real_world_effect": detail.get("real_world_effect"),
        },
    )
    results = [st.get("result") or {} for st in done_steps]
    sc.check(
        "every completed step's own result carries simulated=true and real_world_effect=none",
        bool(results)
        and all(
            r.get("simulated") is True and r.get("real_world_effect") == "none" for r in results
        ),
        [
            {
                "action": st.get("action"),
                "simulated": (st.get("result") or {}).get("simulated"),
                "real_world_effect": (st.get("result") or {}).get("real_world_effect"),
            }
            for st in done_steps
        ],
    )
    sc.data["execution"] = {
        "id": exec_id, "reference": detail.get("reference"), "status": detail.get("status"),
        "playbook": detail.get("playbook"), "requested_by": detail.get("requested_by"),
        "approval": detail.get("approval"), "summary": detail.get("summary"),
        "simulated": detail.get("simulated"), "real_world_effect": detail.get("real_world_effect"),
        "steps": [
            {"id": st.get("id"), "action": st.get("action"), "label": st.get("label"), "status": st.get("status"),
             "skipped_reason": st.get("skipped_reason"), "started_at": st.get("started_at"),
             "finished_at": st.get("finished_at"), "result": st.get("result")}
            for st in steps
        ],
    }  # fmt: skip

    block = next((st for st in steps if st.get("action") == "block_ip"), None)
    if block is not None:
        res = block.get("result") or {}
        entries = res.get("entries", [])
        sc.check(
            "the simulated block_ip declined the lab's private address (not_blockable) instead of claiming a block",
            res.get("would_block") == 0
            and bool(entries)
            and all(e.get("outcome") == "not_blockable" for e in entries),
            {"would_block": res.get("would_block"), "entries": entries},
        )
        sc.notes.append(
            "Every address in this lab is private, so the simulated block_ip correctly reported "
            "'would block 0 of 1' (private addresses are never blockable). The positive path "
            "(would_block > 0 for a public address) is covered by the Day 17 backend tests, "
            "not by this demonstration."
        )

    # No real-world effect: the simulated block_ip / disable_account changed nothing on the target.
    victim = env.shared.get("victim")
    if not victim:  # F can run on its own: make an account the simulated actions are "about"
        account = env.auth.add_user(f"bystander{secrets.token_hex(3)}")
        victim = {"name": account.name, "password": account.password}
    again = env.auth.ssh(victim["name"], victim["password"], "id")  # from the attacker address
    sc.check(
        "after the simulated 'block IP' the attacker address can STILL reach sshd and log in",
        again["exit"] == 0,
        again["exit"],
        0,
    )
    locked = env.auth.sh(f"passwd -S {victim['name']}").stdout.split()
    sc.check(
        "after the simulated 'disable account' the account is NOT locked (passwd -S status P)",
        len(locked) > 1 and locked[1] == "P",
        locked[1] if len(locked) > 1 else locked,
    )
    firewall = env.auth.sh(
        "iptables -S 2>&1 | head -3; nft list ruleset 2>&1 | head -3", check=False
    )
    sc.data["target_firewall_probe"] = (firewall.stdout or "").strip()[:200]

    # Audit history.
    s, audit = api(env, "GET", "/audit?limit=100")
    entries = audit.get("items", []) if s == 200 else []
    related = [
        e
        for e in entries
        if e.get("target_id") == exec_id
        or e.get("action", "").startswith(("response.", "playbook."))
    ]
    actions = [e["action"] for e in related if e.get("target_id") == exec_id]
    sc.check("the audit trail records the request", "response.request" in actions, actions)
    sc.check("the audit trail records the approval", "response.approve" in actions, actions)
    sc.check(
        "the audit trail records the run and its finish",
        "response.run" in actions and "response.finish" in actions,
        actions,
    )
    blob = json.dumps(entries)
    sc.check("the audit trail holds no password, token or key material", all(w not in blob.lower() for w in ("password\":", "token\":", "api_key\":", "authorization")), "none found")  # fmt: skip
    sc.data["audit_entries"] = [{k: e.get(k) for k in ("id", "ts", "actor_id", "actor_role", "action", "outcome", "target_type", "target_id", "details")} for e in related][:25]  # fmt: skip
    s, hist = api(env, "GET", f"/incidents/{inc}/timeline")
    sc.data["incident_timeline_after_response"] = (
        hist.get("items", [])[:15] if isinstance(hist, dict) else None
    )
    env.shared["executed_execution_id"] = exec_id


SCENARIOS: dict[str, tuple[str, Callable[[Env, Scenario], None]]] = {
    "A": ("Normal activity", scenario_a),
    "B": ("Authentication attacks", scenario_b),
    "C": ("Web attacks", scenario_c),
    "D": ("GeoIP (synthetic data) and missing database", scenario_d),
    "E": ("Incident correlation", scenario_e),
    "F": ("Simulated response playbook", scenario_f),
}


def build_env() -> Env:
    state = day19.load_state()
    lab = day19.make_lab(state)
    auth = Target(lab, UBUNTU, "ubuntu")
    web = WebTarget(lab, NGINX_UBUNTU, "ubuntu")
    env = Env(lab=lab, auth=auth, web=web, users=state["users"])
    env.attacker_ip = auth.ip(ATTACKER)
    env.attacker2_ip = auth.ip(day19.ATTACKER2)
    env.client_ip = auth.ip(CLIENT)
    return env


def cmd_run(args: argparse.Namespace) -> int:
    wanted = [k.strip().upper() for k in args.only.split(",") if k.strip()] or list(SCENARIOS)
    env = build_env()
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    path = EVIDENCE_DIR / "evidence.json"
    report: dict[str, Any] = {}
    if path.exists() and args.only:
        report = json.loads(path.read_text())
    report["meta"] = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "label": LABEL,
        "actors": {"benign_client": env.client_ip, "attacker": env.attacker_ip, "attacker2": env.attacker2_ip},
        "note": "Lab evidence only. Not a statement about production readiness or real-world detection rates.",
    }  # fmt: skip
    report.setdefault("scenarios", {})
    code = 0
    for key in wanted:
        title, fn = SCENARIOS[key]
        sc = Scenario(key, title)
        print(f"== {key}. {title}")
        started = time.monotonic()
        try:
            fn(env, sc)
        except Exception as exc:
            sc.error = f"{type(exc).__name__}: {exc}"[:400]
        for c in sc.checks:
            print(
                f"   {'PASS' if c['ok'] else 'FAIL'}  {c['check']}"
                + ("" if c["ok"] else f"  -> {c['observed']!r}")
            )
        if sc.error:
            print(f"   ERROR {sc.error}")
        print(f"   verdict: {sc.verdict} ({time.monotonic() - started:.0f}s)")
        code = code or (0 if sc.verdict == "passed" else 1)
        report["scenarios"][key] = {
            "title": sc.title, "verdict": sc.verdict, "error": sc.error, "checks": sc.checks,
            "data": sc.data, "notes": sc.notes,
        }  # fmt: skip
        path.write_text(json.dumps(report, indent=1, default=str) + "\n")
    print(f"evidence: {path}")
    return code
