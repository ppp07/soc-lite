"""Incident status machine, with the reason each edge exists.

open ─► investigating ─► contained ─► resolved ─► closed
  │           │              │            ▲
  │           └──────────────┴────────────┘
  └────────────────────────────────────────┘ (resolve straight away: benign / false alarm)

* open → investigating: an analyst takes the case. open → contained: containment was done
  before triage began. open → resolved: nothing to investigate (needs resolution details).
* investigating ⇄ contained: containment can fail and the case goes back to investigation.
* resolved → closed: closing is a separate, deliberate step that freezes the record.
* resolved → investigating: the resolution turned out to be wrong (needs a reason).
* closed → investigating: admin only, with a reason. Closed incidents are otherwise immutable.
* Never open ← anything, and never open/investigating/contained → closed directly: a case
  must be resolved (with details) before it can be closed.

"Contained" is a label an analyst sets. SOC-Lite itself never contains anything (ADR-0003).
"""

from app.core.errors import ConflictError
from app.modules.incidents.schemas import IncidentStatus

S = IncidentStatus

INCIDENT_TRANSITIONS: dict[IncidentStatus, frozenset[IncidentStatus]] = {
    S.OPEN: frozenset({S.INVESTIGATING, S.CONTAINED, S.RESOLVED}),
    S.INVESTIGATING: frozenset({S.CONTAINED, S.RESOLVED}),
    S.CONTAINED: frozenset({S.INVESTIGATING, S.RESOLVED}),
    S.RESOLVED: frozenset({S.CLOSED, S.INVESTIGATING}),
    S.CLOSED: frozenset({S.INVESTIGATING}),
}
REOPEN_EDGES = frozenset({(S.RESOLVED, S.INVESTIGATING), (S.CLOSED, S.INVESTIGATING)})


def check_transition(current: IncidentStatus, target: IncidentStatus) -> None:
    if target not in INCIDENT_TRANSITIONS[current]:
        allowed = ", ".join(sorted(s.value for s in INCIDENT_TRANSITIONS[current]))
        raise ConflictError(
            f"An incident that is '{current.value}' cannot move to '{target.value}'. "
            f"Allowed: {allowed}."
        )
