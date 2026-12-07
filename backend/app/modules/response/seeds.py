"""Starter playbooks (installed on request, never automatically). All simulated."""

from typing import Any

SEED_PLAYBOOKS: list[dict[str, Any]] = [
    {
        "name": "Contain a brute-force source",
        "description": "Simulate blocking the attacking addresses, then summarise the evidence "
        "and tell the analysts. Approval required.",
        "severities": ["high", "critical"],
        "requires_approval": True,
        "steps": [
            {"id": "evidence", "action": "collect_evidence"},
            {
                "id": "block",
                "action": "block_ip",
                "depends_on": ["evidence"],
                "condition": {"type": "has_ips"},
            },
            {
                "id": "notify",
                "action": "notify_analyst",
                "params": {"template": "containment_review"},
                "depends_on": ["evidence"],
            },
        ],
    },
    {
        "name": "Suspected account compromise",
        "description": "Simulate disabling the affected accounts after summarising evidence. "
        "Approval required.",
        "severities": ["medium", "high", "critical"],
        "requires_approval": True,
        "steps": [
            {"id": "evidence", "action": "collect_evidence"},
            {
                "id": "disable",
                "action": "disable_account",
                "depends_on": ["evidence"],
                "condition": {"type": "has_users"},
            },
            {
                "id": "notify",
                "action": "notify_analyst",
                "params": {"template": "escalation"},
                "condition": {"type": "severity_at_least", "value": "high"},
            },
        ],
    },
    {
        "name": "Evidence summary and analyst notice",
        "description": "Read-only: summarise the incident's evidence and generate an analyst "
        "notification. No approval needed because nothing impactful is simulated.",
        "severities": ["info", "low", "medium", "high", "critical"],
        "requires_approval": False,
        "steps": [
            {"id": "evidence", "action": "collect_evidence"},
            {
                "id": "notify",
                "action": "notify_analyst",
                "params": {"template": "incident_summary"},
                "depends_on": ["evidence"],
            },
        ],
    },
]
