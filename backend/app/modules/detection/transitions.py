"""Alert status machine. Pure data + one function, so the rules are reviewable in one place.

new ──► acknowledged ──► in_progress ──► resolved
 │            │               │      └──► false_positive
 └────────────┴───────────────┴──► resolved / false_positive   (closing needs a resolution)
resolved / false_positive ──► in_progress                      (reopen needs a reason)

Closed alerts are never merged into by the detection engine (it reports them as suppressed),
and reopening one makes it eligible for merging again.
"""

from app.core.errors import ConflictError
from app.modules.detection.schemas import AlertStatus

S = AlertStatus

ALERT_TRANSITIONS: dict[AlertStatus, frozenset[AlertStatus]] = {
    S.NEW: frozenset({S.ACKNOWLEDGED, S.IN_PROGRESS, S.RESOLVED, S.FALSE_POSITIVE}),
    S.ACKNOWLEDGED: frozenset({S.IN_PROGRESS, S.RESOLVED, S.FALSE_POSITIVE}),
    S.IN_PROGRESS: frozenset({S.RESOLVED, S.FALSE_POSITIVE}),
    S.RESOLVED: frozenset({S.IN_PROGRESS}),
    S.FALSE_POSITIVE: frozenset({S.IN_PROGRESS}),
}
CLOSED_STATUSES = frozenset({S.RESOLVED, S.FALSE_POSITIVE})


def check_transition(current: AlertStatus, target: AlertStatus) -> None:
    if target not in ALERT_TRANSITIONS[current]:
        allowed = ", ".join(sorted(s.value for s in ALERT_TRANSITIONS[current]))
        raise ConflictError(
            f"An alert that is '{current.value}' cannot move to '{target.value}'. "
            f"Allowed: {allowed}."
        )
