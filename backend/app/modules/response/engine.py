"""The playbook engine's pure decisions: what runs, what is skipped, how it ends, what is frozen.

No I/O here. The service persists; this module only computes from plain data, so every rule is
unit-testable and cannot reach a database, network or process.
"""

import hashlib
import json
from collections.abc import Iterable
from typing import Any

from app.modules.events.schemas import Severity
from app.modules.response.actions import SimContext
from app.modules.response.schemas import ConditionType, ExecutionStatus, StepStatus

SNAPSHOT_FIELDS = (
    "name", "description", "severities", "incident_statuses", "requires_approval", "steps",
)  # fmt: skip


def definition_snapshot(body: dict[str, Any]) -> dict[str, Any]:
    """The exact definition an execution will use: a deep, JSON-only copy of the editable fields."""
    copy: dict[str, Any] = json.loads(
        json.dumps({k: body[k] for k in SNAPSHOT_FIELDS}, sort_keys=True)
    )
    return copy


def definition_hash(snapshot: dict[str, Any]) -> str:
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def decide_step(
    step: dict[str, Any], statuses: dict[str, StepStatus], ctx: SimContext
) -> tuple[bool, str | None]:
    """(run, skipped_reason). A step runs only if every dependency completed and its condition
    holds; a skipped or failed dependency skips its dependents (the reason names it)."""
    for dep in step.get("depends_on", []):
        if statuses.get(dep) is not StepStatus.COMPLETED:
            return False, f"dependency_not_met:{dep}"
    condition = step.get("condition")
    if condition:
        kind = ConditionType(condition["type"])
        if kind is ConditionType.HAS_IPS and not ctx.ips:
            return False, "condition_not_met:has_ips"
        if kind is ConditionType.HAS_USERS and not ctx.users:
            return False, "condition_not_met:has_users"
        if kind is ConditionType.SEVERITY_AT_LEAST:
            floor = Severity(condition["value"])
            if Severity(ctx.severity).rank < floor.rank:
                return False, f"condition_not_met:severity_below_{floor.value}"
    return True, None


def final_status(statuses: Iterable[StepStatus], *, cancelled: bool) -> ExecutionStatus:
    """How a finished run is classified.

    cancelled: stopped on request. failed: something failed and nothing completed.
    partially_completed: something failed and something completed. completed: nothing failed
    (steps skipped by a condition or dependency are expected and do not make it partial).
    """
    values = list(statuses)
    if cancelled:
        return ExecutionStatus.CANCELLED
    failed = StepStatus.FAILED in values
    done = StepStatus.COMPLETED in values
    if failed and done:
        return ExecutionStatus.PARTIALLY_COMPLETED
    if failed:
        return ExecutionStatus.FAILED
    return ExecutionStatus.COMPLETED
