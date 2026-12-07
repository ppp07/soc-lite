"""Response-shape contracts for the simulated response API (Day 17), from the REAL API.

Same mechanism as ``test_response_contracts``: field names and JSON types are compared with a
committed snapshot that the frontend zod schemas are tested against. Regenerate deliberately with
``UPDATE_CONTRACT_SNAPSHOTS=1`` and review the diff of ``response_playbooks.json``.
"""

import json
import os
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.integration.conftest import Team
from tests.integration.helpers import API
from tests.integration.test_incidents import create
from tests.integration.test_response_contracts import shape
from tests.integration.test_response_playbooks import (
    R,
    act,
    launch,
    make_playbook,
)

pytestmark = pytest.mark.mongo

SNAPSHOT = Path(__file__).resolve().parents[1] / "contract_shapes" / "response_playbooks.json"


def collect(client: TestClient, team: Team, alert_ids: list[str]) -> dict[str, Any]:
    viewer = team.tokens["viewer"]
    incident = create(client, team, alert_ids[:2], severity="high")
    playbook = make_playbook(client, team)
    pending = launch(client, team, incident["id"], playbook["id"]).json()
    done_pb = make_playbook(client, team, name="Partial", steps=[{"id": "b", "action": "block_ip"}])
    manual = create(client, team, title="No entities here", severity="low")
    failing = launch(client, team, manual["id"], done_pb["id"]).json()
    act(client, team, failing["id"], "approve", "admin")
    act(client, team, failing["id"], "run", "analyst")
    act(client, team, pending["id"], "approve", "admin")
    ran = act(client, team, pending["id"], "run", "analyst").json()
    return {
        "GET /response/actions": client.get(f"{R}/actions", headers=viewer).json(),
        "GET /response/playbooks": client.get(f"{R}/playbooks", headers=viewer).json(),
        "GET /response/playbooks/{id}": client.get(
            f"{R}/playbooks/{playbook['id']}", headers=viewer
        ).json(),
        "GET /response/executions": client.get(f"{R}/executions", headers=viewer).json(),
        "GET /response/executions/{id}": ran,
        "GET /response/executions/{id} (failed step)": client.get(
            f"{R}/executions/{failing['id']}", headers=viewer
        ).json(),
        "GET /incidents/{id}/timeline": client.get(
            f"{API}/incidents/{incident['id']}/timeline", headers=viewer
        ).json(),
    }


def test_responses_match_the_committed_shapes(
    db_client: TestClient, team: Team, alert_ids: list[str]
) -> None:
    actual = {name: shape(resp) for name, resp in collect(db_client, team, alert_ids).items()}
    if os.environ.get("UPDATE_CONTRACT_SNAPSHOTS") == "1":
        SNAPSHOT.write_text(json.dumps(actual, indent=2, sort_keys=True) + "\n")
    expected = json.loads(SNAPSHOT.read_text())
    drift = {n: (expected.get(n), s) for n, s in actual.items() if expected.get(n) != s}
    assert not drift, (
        "response shape changed: update the frontend schemas, then regenerate with "
        "UPDATE_CONTRACT_SNAPSHOTS=1\n" + json.dumps(drift, indent=2, sort_keys=True)
    )
    assert set(actual) == set(expected)
