"""Audit trail for the investigation workflow: who, what, where, never the content."""

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API, Seeder

pytestmark = pytest.mark.mongo

RESOLUTION = {"type": "benign", "summary": "Scheduled vulnerability scan by the IT team"}


def test_every_workflow_action_is_audited_with_actor_target_and_request_id(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    h, alert = team.tokens["analyst"], alert_ids[0]
    secret_text = "customer-token-ABC123 seen in logs"
    calls = [
        db_client.post(f"{API}/alerts/{alert}/acknowledge", headers=h),
        db_client.put(
            f"{API}/alerts/{alert}/assignee", json={"assignee_id": team.ids["analyst2"]}, headers=h
        ),
        db_client.post(f"{API}/alerts/{alert}/notes", json={"text": secret_text}, headers=h),
        db_client.post(
            f"{API}/alerts/{alert}/status",
            json={"status": "resolved", "resolution": "benign_activity"},
            headers=h,
        ),
        db_client.post(f"{API}/alerts/{alert}/reopen", json={"reason": "back again"}, headers=h),
    ]
    assert [c.status_code for c in calls] == [200, 200, 201, 200, 200]
    created = db_client.post(
        f"{API}/incidents", json={"title": "Audit trail case", "alert_ids": [alert]}, headers=h
    ).json()
    iid = created["id"]
    base = f"{API}/incidents/{iid}"
    db_client.put(f"{base}/assignee", json={"assignee_id": team.ids["analyst2"]}, headers=h)
    db_client.post(f"{base}/notes", json={"text": secret_text}, headers=h)
    db_client.post(f"{base}/status", json={"status": "investigating"}, headers=h)
    db_client.post(
        f"{base}/status", json={"status": "resolved", "resolution": RESOLUTION}, headers=h
    )
    db_client.post(f"{base}/status", json={"status": "closed", "note": "done"}, headers=h)

    expected = {
        "alert.acknowledge", "alert.assign", "alert.note_add", "alert.status_change",
        "alert.reopen", "incident.create", "incident.assign", "incident.note_add",
        "incident.status_change", "incident.resolve", "incident.close",
    }  # fmt: skip
    records = [r for r in seed.audit() if r["action"] in expected]
    assert {r["action"] for r in records} == expected
    for record in records:
        assert record["actor_id"] == team.ids["analyst"]
        assert record["actor_role"] == "analyst"
        assert record["outcome"] == "success"
        assert record["target_id"] in {alert, iid}
        assert record["request_id"]
        assert record["ts"]
    # Content and secrets are never copied into the audit log (the timeline holds notes).
    assert secret_text not in str(seed.audit())
    assert "Scheduled vulnerability scan" not in str(seed.audit())


def test_denied_attempts_are_audited_and_change_nothing(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    r = db_client.post(f"{API}/alerts/{alert_ids[0]}/acknowledge", headers=team.tokens["viewer"])
    assert r.status_code == 403
    denied = seed.audit(action="authz.denied", actor_id=team.ids["viewer"])
    assert len(denied) == 1
    assert denied[0]["outcome"] == "denied"
    assert not seed.audit(action="alert.acknowledge")
    shown = db_client.get(f"{API}/alerts/{alert_ids[0]}", headers=team.tokens["viewer"]).json()
    assert shown["status"] == "new"


def test_failed_validation_leaves_no_audit_record(
    db_client: TestClient, team: Team, alert_ids: list[str], seed: Seeder
) -> None:
    h = team.tokens["analyst"]
    db_client.post(f"{API}/alerts/{alert_ids[0]}/status", json={"status": "resolved"}, headers=h)
    db_client.put(f"{API}/alerts/{alert_ids[0]}/assignee", json={"assignee_id": "bad"}, headers=h)
    assert seed.audit(action={"$in": ["alert.status_change", "alert.assign"]}) == []
