"""Automatic incident grouping through the real API: creation, idempotency, reasons, lifecycle,
analyst override, RBAC and audit. Simulated alerts only."""

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from bson import ObjectId
from fastapi.testclient import TestClient
from pymongo import MongoClient

from tests.integration.conftest import Team
from tests.integration.helpers import API
from tests.integration.test_response_contracts import shape

pytestmark = pytest.mark.mongo

IP = "198.51.100.7"


class Alerts:
    """Inserts alert documents directly (what detection would have stored)."""

    def __init__(self, uri: str, db: str) -> None:
        self._uri, self._db = uri, db

    def add(
        self,
        minutes_ago: float = 10,
        *,
        ips: tuple[str, ...] = (IP,),
        users: tuple[str, ...] = (),
        severity: str = "high",
        rule: str = "auth.brute_force",
        length_minutes: float = 1,
        status: str = "new",
    ) -> str:
        now = datetime.now(UTC)
        first = now - timedelta(minutes=minutes_ago)
        rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[severity]
        with MongoClient[dict[str, Any]](self._uri) as client:
            oid = ObjectId()
            client[self._db].alerts.insert_one(
                {
                    "_id": oid,
                    "rule_key": rule,
                    "rule_name": rule,
                    "title": f"{rule} {oid}",
                    "description": "simulated",
                    "severity": severity,
                    "severity_rank": rank,
                    "severity_reason": "simulated",
                    "status": status,
                    "fingerprint": str(oid),
                    "entity_key": "x",
                    "entities": {"ips": list(ips), "users": list(users)},
                    "first_seen": first,
                    "last_seen": first + timedelta(minutes=length_minutes),
                    "count": 1,
                    "window_seconds": 300,
                    "mitre": [],
                    "mitre_unmapped_reason": None,
                    "evidence_event_ids": [],
                    "rule_params": {},
                    "details": {},
                    "created_at": now,
                    "updated_at": now,
                }
            )
            return str(oid)


@pytest.fixture
def alerts(mongo_uri: str, db_name: str, db_client: TestClient) -> Alerts:
    _ = db_client
    return Alerts(mongo_uri, db_name)


def correlate(client: TestClient, team: Team, who: str = "admin") -> Any:
    return client.post(f"{API}/incidents/correlate", headers=team.tokens[who])


def incidents(client: TestClient, team: Team, **params: str) -> list[dict[str, Any]]:
    r = client.get(f"{API}/incidents", params=params, headers=team.tokens["viewer"])
    assert r.status_code == 200, r.text
    items: list[dict[str, Any]] = r.json()["items"]
    return items


def detail(client: TestClient, team: Team, incident_id: str) -> dict[str, Any]:
    r = client.get(f"{API}/incidents/{incident_id}", headers=team.tokens["viewer"])
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    return body


def audit_actions(seed_client: TestClient, team: Team) -> list[str]:
    r = seed_client.get(f"{API}/audit", params={"limit": 100}, headers=team.tokens["admin"])
    assert r.status_code == 200, r.text
    return [i["action"] for i in r.json()["items"]]


# --- creation ---------------------------------------------------------------------------------


def test_related_alerts_become_one_auto_incident_with_reasons(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    a = alerts.add(30, rule="auth.brute_force", severity="high")
    b = alerts.add(20, rule="auth.success_after_failures", severity="critical", users=("alice",))
    unrelated = alerts.add(25, ips=("203.0.113.50",), severity="medium")
    summary = correlate(db_client, team)
    assert summary.status_code == 200, summary.text
    body = summary.json()
    assert body["incidents_created"] == 1
    assert body["errors"] == 0
    [inc] = incidents(db_client, team, origin="auto")
    assert inc["origin"] == "auto"
    assert inc["created_by"] == "system"
    assert inc["severity"] == "critical"
    assert inc["alert_count"] == 2
    assert inc["entities"] == {"ips": [IP], "users": ["alice"]}
    full = detail(db_client, team, inc["id"])
    assert [x["id"] for x in full["alerts"]] == [a, b]  # chronological
    assert unrelated not in {x["id"] for x in full["alerts"]}
    by_alert = {c["alert_id"]: c for c in full["correlation"]}
    assert by_alert[a]["role"] == "seed"
    assert by_alert[b]["role"] == "related"
    assert by_alert[b]["matched"] == a
    assert by_alert[b]["signals"] == [{"type": "source_ip", "value": IP}]
    assert by_alert[b]["method"] == "auto"
    timeline = db_client.get(
        f"{API}/incidents/{inc['id']}/timeline", headers=team.tokens["viewer"]
    ).json()["items"]
    assert [(e["kind"], e["actor_username"]) for e in timeline] == [("created", "system")]
    alert_detail = db_client.get(f"{API}/alerts/{a}", headers=team.tokens["viewer"]).json()
    assert alert_detail["incident"]["reference"] == inc["reference"]
    assert "incident.auto_create" in audit_actions(db_client, team)


def test_nothing_is_grouped_for_unrelated_alerts_or_one_medium_alert(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    alerts.add(10, ips=("203.0.113.1",), severity="medium")
    alerts.add(10, ips=("203.0.113.2",), severity="medium")
    alerts.add(10, ips=("203.0.113.3",), severity="low", rule="auth.repeated_failed_login")
    body = correlate(db_client, team).json()
    assert body["incidents_created"] == 0
    assert incidents(db_client, team) == []


def test_rerunning_is_idempotent(db_client: TestClient, team: Team, alerts: Alerts) -> None:
    alerts.add(30)
    alerts.add(20)
    first = correlate(db_client, team).json()
    second = correlate(db_client, team).json()
    third = correlate(db_client, team).json()
    assert first["incidents_created"] == 1
    assert (second["incidents_created"], second["alerts_attached"]) == (0, 0)
    assert (third["incidents_created"], third["alerts_attached"]) == (0, 0)
    assert len(incidents(db_client, team)) == 1


def test_alerts_already_in_a_manual_incident_are_left_alone(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    a, b = alerts.add(30), alerts.add(20)
    r = db_client.post(
        f"{API}/incidents",
        json={"title": "Analyst case", "alert_ids": [a, b]},
        headers=team.tokens["analyst"],
    )
    assert r.status_code == 201
    assert correlate(db_client, team).json()["incidents_created"] == 0
    assert [i["origin"] for i in incidents(db_client, team)] == ["manual"]


def test_resolved_alerts_are_not_grouped(db_client: TestClient, team: Team, alerts: Alerts) -> None:
    alerts.add(30, status="resolved")
    alerts.add(20, status="false_positive")
    assert correlate(db_client, team).json()["incidents_created"] == 0


# --- later alerts and lifecycle ---------------------------------------------------------------


def test_a_later_related_alert_joins_the_incident_and_escalates_it(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    alerts.add(30, severity="high")
    alerts.add(25, severity="medium")
    correlate(db_client, team)
    [inc] = incidents(db_client, team)
    assert inc["severity"] == "high"
    late = alerts.add(
        5, severity="critical", ips=(IP, "198.51.100.8"), rule="auth.success_after_failures"
    )
    body = correlate(db_client, team).json()
    assert body["incidents_created"] == 0
    assert body["alerts_attached"] == 1
    full = detail(db_client, team, inc["id"])
    assert late in {x["id"] for x in full["alerts"]}
    assert full["alert_count"] == 3
    assert full["severity"] == "critical"
    assert full["entities"]["ips"] == [IP, "198.51.100.8"]
    attached = next(c for c in full["correlation"] if c["alert_id"] == late)
    assert attached["role"] == "attached"
    assert attached["matched"] == inc["reference"]  # matched the incident, not one alert
    assert attached["signals"] == [{"type": "source_ip", "value": IP}]


def test_an_analyst_severity_edit_is_not_overwritten_by_escalation(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    alerts.add(30, severity="high")
    alerts.add(25, severity="high")
    correlate(db_client, team)
    [inc] = incidents(db_client, team)
    r = db_client.patch(
        f"{API}/incidents/{inc['id']}", json={"severity": "low"}, headers=team.tokens["analyst"]
    )
    assert r.status_code == 200, r.text
    alerts.add(5, severity="critical", rule="auth.success_after_failures")
    correlate(db_client, team)
    assert detail(db_client, team, inc["id"])["severity"] == "low"
    assert detail(db_client, team, inc["id"])["alert_count"] == 3


def resolve(client: TestClient, team: Team, incident_id: str) -> None:
    r = client.post(
        f"{API}/incidents/{incident_id}/status",
        json={
            "status": "resolved",
            "resolution": {"type": "remediated", "summary": "Handled by the analyst team"},
        },
        headers=team.tokens["analyst"],
    )
    assert r.status_code == 200, r.text


def test_a_new_alert_reopens_a_recently_resolved_incident(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    alerts.add(30)
    alerts.add(25)
    correlate(db_client, team)
    [inc] = incidents(db_client, team)
    resolve(db_client, team, inc["id"])
    alerts.add(2, rule="auth.success_after_failures")
    body = correlate(db_client, team).json()
    assert body["incidents_reopened"] == 1
    after = detail(db_client, team, inc["id"])
    assert after["status"] == "investigating"
    assert after["resolved_at"] is None
    assert after["resolution"] is None
    assert after["alert_count"] == 3
    kinds = [
        (e["kind"], e["actor_username"])
        for e in db_client.get(
            f"{API}/incidents/{inc['id']}/timeline", headers=team.tokens["viewer"]
        ).json()["items"]
    ]
    assert ("reopened", "system") in kinds
    assert "incident.auto_reopen" in audit_actions(db_client, team)


def test_a_closed_incident_is_never_modified_a_new_one_follows_it(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    alerts.add(30)
    alerts.add(25)
    correlate(db_client, team)
    [inc] = incidents(db_client, team)
    resolve(db_client, team, inc["id"])
    closed = db_client.post(
        f"{API}/incidents/{inc['id']}/status",
        json={"status": "closed", "note": "Confirmed fixed"},
        headers=team.tokens["analyst"],
    )
    assert closed.status_code == 200
    before = detail(db_client, team, inc["id"])
    alerts.add(2, severity="critical", rule="auth.success_after_failures")
    body = correlate(db_client, team).json()
    assert (body["incidents_created"], body["incidents_reopened"]) == (1, 0)
    after = detail(db_client, team, inc["id"])
    assert after == before  # not touched at all, including updated_at
    newest = incidents(db_client, team, origin="auto", status="open")
    assert len(newest) == 1
    assert newest[0]["related_reference"] == inc["reference"]


def test_a_long_resolved_incident_gets_a_follow_up_not_a_reopen(
    db_client: TestClient, team: Team, alerts: Alerts, mongo_uri: str, db_name: str
) -> None:
    alerts.add(30)
    alerts.add(25)
    correlate(db_client, team)
    [inc] = incidents(db_client, team)
    resolve(db_client, team, inc["id"])
    with MongoClient[dict[str, Any]](mongo_uri) as client:  # resolved three days ago
        client[db_name].incidents.update_one(
            {"_id": ObjectId(inc["id"])},
            {"$set": {"resolved_at": datetime.now(UTC) - timedelta(days=3)}},
        )
    alerts.add(2, severity="critical", rule="auth.success_after_failures")
    body = correlate(db_client, team).json()
    assert (body["incidents_created"], body["incidents_reopened"]) == (1, 0)
    assert detail(db_client, team, inc["id"])["status"] == "resolved"


# --- analyst override -------------------------------------------------------------------------


def test_an_alert_removed_by_an_analyst_is_not_grouped_again(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    a = alerts.add(30)
    alerts.add(25)
    c = alerts.add(20)
    correlate(db_client, team)
    [inc] = incidents(db_client, team)
    assert inc["alert_count"] == 3
    r = db_client.delete(f"{API}/incidents/{inc['id']}/alerts/{c}", headers=team.tokens["analyst"])
    assert r.status_code == 200, r.text
    body = correlate(db_client, team).json()
    assert (body["incidents_created"], body["alerts_attached"]) == (0, 0)
    ids = {x["id"] for x in detail(db_client, team, inc["id"])["alerts"]}
    assert c not in ids
    assert a in ids
    alert = db_client.get(f"{API}/alerts/{c}", headers=team.tokens["viewer"]).json()
    assert alert["incident"] is None


def test_a_manual_link_removal_is_not_an_exclusion(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    a, b = alerts.add(30), alerts.add(25)
    r = db_client.post(
        f"{API}/incidents",
        json={"title": "Analyst case", "alert_ids": [a]},
        headers=team.tokens["analyst"],
    )
    manual = r.json()
    db_client.delete(f"{API}/incidents/{manual['id']}/alerts/{a}", headers=team.tokens["analyst"])
    assert correlate(db_client, team).json()["incidents_created"] == 1  # a and b group now
    assert b in {
        x["id"]
        for i in incidents(db_client, team, origin="auto")
        for x in detail(db_client, team, i["id"])["alerts"]
    }


# --- RBAC, filters, contract ------------------------------------------------------------------


@pytest.mark.parametrize(("who", "expected"), [("viewer", 403), ("analyst", 403), ("admin", 200)])
def test_only_admins_can_trigger_correlation(
    db_client: TestClient, team: Team, who: str, expected: int
) -> None:
    assert correlate(db_client, team, who).status_code == expected


def test_correlation_requires_authentication(db_client: TestClient, team: Team) -> None:
    _ = team
    assert db_client.post(f"{API}/incidents/correlate").status_code == 401


def test_a_denied_attempt_changes_nothing(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    alerts.add(30)
    alerts.add(25)
    assert correlate(db_client, team, "analyst").status_code == 403
    assert incidents(db_client, team) == []


def test_origin_filter_and_default_values_for_manual_incidents(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    alerts.add(30)
    alerts.add(25)
    correlate(db_client, team)
    db_client.post(
        f"{API}/incidents", json={"title": "Manual case"}, headers=team.tokens["analyst"]
    )
    assert [i["origin"] for i in incidents(db_client, team, origin="auto")] == ["auto"]
    manual = incidents(db_client, team, origin="manual")
    assert [i["title"] for i in manual] == ["Manual case"]
    assert manual[0]["entities"] == {"ips": [], "users": []}
    assert manual[0]["last_alert_at"] is None
    assert (
        db_client.get(
            f"{API}/incidents", params={"origin": "bogus"}, headers=team.tokens["viewer"]
        ).status_code
        == 422
    )


def test_detail_correlation_marks_manual_links(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    a = alerts.add(30)
    r = db_client.post(
        f"{API}/incidents",
        json={"title": "Analyst case", "alert_ids": [a]},
        headers=team.tokens["analyst"],
    )
    [c] = r.json()["correlation"]
    assert (c["method"], c["role"], c["signals"]) == ("manual", "manual", [])


# --- contract ---------------------------------------------------------------------------------

SNAPSHOT = Path(__file__).resolve().parents[1] / "contract_shapes" / "incident_grouping.json"


def test_response_shapes_match_the_recorded_contract(
    db_client: TestClient, team: Team, alerts: Alerts
) -> None:
    """Field names and JSON types of the incident list, detail and correlation run, compared with
    a committed snapshot that the frontend schemas are tested against. Regenerate deliberately
    with ``UPDATE_CONTRACT_SNAPSHOTS=1`` and review the diff."""
    alerts.add(30, users=("alice",))
    alerts.add(20, rule="auth.success_after_failures", users=("alice",))
    run = correlate(db_client, team)
    [inc] = incidents(db_client, team)
    resolve(db_client, team, inc["id"])
    alerts.add(2, rule="auth.success_after_failures")
    correlate(
        db_client, team
    )  # reopens: the incident now has an auto link with an 'attached' reason
    listing = db_client.get(f"{API}/incidents", headers=team.tokens["viewer"]).json()
    recorded = {
        "POST /incidents/correlate": shape(run.json()),
        "GET /incidents": shape(listing),
        "GET /incidents/{id}": shape(detail(db_client, team, inc["id"])),
    }
    if os.environ.get("UPDATE_CONTRACT_SNAPSHOTS") == "1":
        SNAPSHOT.write_text(json.dumps(recorded, indent=2, sort_keys=True) + "\n")
    expected = json.loads(SNAPSHOT.read_text())
    assert recorded == expected, (
        "An incident response changed shape. Update the frontend schemas "
        "(frontend/src/api/schemas/workflow.ts), then regenerate with UPDATE_CONTRACT_SNAPSHOTS=1."
    )
