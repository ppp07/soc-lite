"""Execution status machine. Every requested change is checked here, server-side.

pending_approval ─► approved ─► running ─► completed | partially_completed | failed | cancelled
        │               │
        ├─► rejected    └─► cancelled
        └─► cancelled

* A playbook that needs no approval is created directly as ``approved``.
* ``running`` is only entered by one claimant (compare-and-set), and leaves it exactly once.
* Cancelling while ``running`` is cooperative: a flag is set and the run stops between steps.
* Terminal states never change again.
"""

from app.core.errors import ConflictError
from app.modules.response.schemas import ExecutionStatus

S = ExecutionStatus

TRANSITIONS: dict[ExecutionStatus, frozenset[ExecutionStatus]] = {
    S.PENDING_APPROVAL: frozenset({S.APPROVED, S.REJECTED, S.CANCELLED}),
    S.APPROVED: frozenset({S.RUNNING, S.CANCELLED}),
    S.RUNNING: frozenset({S.COMPLETED, S.PARTIALLY_COMPLETED, S.FAILED, S.CANCELLED}),
    S.COMPLETED: frozenset(),
    S.PARTIALLY_COMPLETED: frozenset(),
    S.FAILED: frozenset(),
    S.REJECTED: frozenset(),
    S.CANCELLED: frozenset(),
}
ACTIVE = frozenset({S.PENDING_APPROVAL, S.APPROVED, S.RUNNING})


def check_transition(current: ExecutionStatus, target: ExecutionStatus) -> None:
    if target not in TRANSITIONS[current]:
        raise ConflictError(
            f"An execution that is '{current.value}' cannot move to '{target.value}'."
        )
