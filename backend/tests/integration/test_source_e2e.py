"""End to end for the one integration that exists: a generic HTTP JSON producer.

The payloads are read from docs/integrations.md, so the documentation cannot drift from what the
system accepts. The path exercised: register a source, issue a bound key, ingest the documented
payloads, run the real detection engine, read the dashboard aggregates, and receive the SSE
invalidation hint. (Other senders are NOT covered; see the "Verification status" table.)
"""

import json
import re
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API, ingest
from tests.integration.test_stream import read_frames

pytestmark = pytest.mark.mongo

DOC = Path(__file__).resolve().parents[3] / "docs" / "integrations.md"


def doc_example(name: str, *, index: int = 0) -> Any:
    text = DOC.read_text()
    match = re.search(rf"<!-- example: {re.escape(name)} -->\s*```json\n(.*?)\n```", text, re.S)
    assert match, f"example {name!r} missing from docs/integrations.md"
    body = match.group(1)

    def now(m: re.Match[str]) -> str:
        return (datetime.now(UTC) - timedelta(seconds=int(m.group(1)))).isoformat()

    body = re.sub(r"\{\{NOW-(\d+)\}\}", now, body).replace("{{INDEX}}", str(index))
    return json.loads(body)


def test_documented_producer_flow_end_to_end(db_client: TestClient, team: Team) -> None:
    admin, viewer = team.tokens["admin"], team.tokens["viewer"]

    # 1-2. register + bound key, exactly as the guide shows (name and allow-list included)
    source = db_client.post(
        f"{API}/sources",
        json={
            "name": "edge-web-01",
            "kind": "generic_http",
            "description": "Edge web server log shipper",
            "allowed_apps": ["sshd", "nginx"],
        },
        headers=admin,
    ).json()
    key = db_client.post(
        f"{API}/sources/{source['id']}/keys", json={"name": "primary"}, headers=admin
    ).json()["api_key"]

    # 3. the documented single-event payloads are accepted as written
    for name in ("ssh-failure", "web-request"):
        payload = doc_example(name)
        response = db_client.post(f"{API}/ingest/events", json=payload, headers={"X-API-Key": key})
        assert response.status_code == 201, (name, response.text)
        assert response.json()["accepted"] == 1
        # idempotent re-delivery by fingerprint, as documented
        again = db_client.post(f"{API}/ingest/events", json=payload, headers={"X-API-Key": key})
        assert again.json()["duplicates"] == 1

    # the documented burst element, repeated, produces a detection through the real engine
    burst = [doc_example("burst-element", index=i) for i in range(25)]
    assert ingest(db_client, key, burst).status_code == 201

    # detection -> alert (real rules, nothing mocked)
    run = db_client.post(f"{API}/detection/run", headers=admin)
    assert run.status_code == 200, run.text
    alerts = db_client.get(f"{API}/alerts", headers=viewer).json()["items"]
    assert any("203.0.113.9" in a["entities"]["ips"] for a in alerts), alerts

    # the dashboard aggregates reflect what was sent
    summary = db_client.get(f"{API}/dashboard/summary", headers=viewer).json()
    assert summary["events_total"]["value"] == 27
    top = db_client.get(f"{API}/dashboard/top?field=source_ip", headers=viewer).json()
    assert top["items"][0] == {"key": "203.0.113.9", "count": 25}

    # source health reflects it too
    detail = db_client.get(f"{API}/sources/{source['id']}", headers=team.tokens["analyst"]).json()
    assert detail["stats"]["accepted"] == 27
    assert detail["stats"]["duplicates"] == 2
    assert detail["last_seen_at"]

    # a sender outside the allow-list is refused, as documented
    rogue = doc_example("web-request")
    rogue["events"][0].update(source_app="postgres", fingerprint="rogue-1")
    refused = db_client.post(f"{API}/ingest/events", json=rogue, headers={"X-API-Key": key})
    assert refused.status_code == 422


def test_ingest_wakes_a_connected_viewer_with_a_hint_only(
    db_client: TestClient, team: Team
) -> None:
    admin = team.tokens["admin"]
    source = db_client.post(f"{API}/sources", json={"name": "edge-web-02"}, headers=admin).json()
    key = db_client.post(
        f"{API}/sources/{source['id']}/keys", json={"name": "primary"}, headers=admin
    ).json()["api_key"]
    payload = doc_example("ssh-failure")
    payload["events"][0]["fingerprint"] = "sse-1"

    def send() -> None:
        time.sleep(0.5)
        db_client.post(f"{API}/ingest/events", json=payload, headers={"X-API-Key": key})

    thread = threading.Thread(target=send)
    thread.start()
    frames = read_frames(db_client, team.tokens["viewer"], stop_after=2)
    thread.join()
    assert 'data: {"topics":["dashboard","events"]}' in frames
    assert "203.0.113.50" not in "".join(frames)  # no event content in the stream
