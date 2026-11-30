# 0010. Alert investigation and incident management

- Status: Accepted
- Date: 2026-11-30

## Context

Day 6 produced alerts with deduplication but no way to work them. Day 7 adds the analyst
workflow (acknowledge, assign, annotate, close, reopen), incidents that group alerts, and
the first authenticated use of the API from the frontend. Several choices were not fixed by
the earlier design documents; they are recorded here, with the ones that deserve a second
look marked **Review**.

## Decision

1. **Alerts and incidents are separate records.** An alert is a detection finding; an
   incident is an investigation that references alerts. Incident status changes, including
   resolve and close, never write to an alert (verified byte-for-byte in a test).
2. **An alert belongs to at most one incident (Review).** The relation lives in
   `incident_alerts`, with a unique index on `alert_id`. This makes a duplicate
   alert-to-incident relationship impossible at the database level and keeps the UI
   unambiguous. If many-to-many is wanted later, replace that index with a unique
   `(incident_id, alert_id)` index; nothing else depends on the stricter rule. The
   relationship is retained after an incident closes (it is history); an analyst can unlink
   an alert from an open incident to correct a mistake.
3. **Explicit state machines, validated in the service layer, applied with compare-and-set.**
   Each change is a conditional update on the expected current status, so two analysts
   cannot silently overwrite each other (the loser gets `409`). The same compare-and-set
   applies to assignment (on the assignee that was read) and to incident edits (on exactly the
   fields being changed, so unrelated concurrent edits, notes and links do not conflict). Tables and the reasons for
   each edge are in `detection/transitions.py` and `incidents/transitions.py`, and the
   tests assert every possible pair.
   - Alerts: `new → acknowledged → in_progress → resolved | false_positive`, with
     `new`/`acknowledged` allowed to close directly. Closing needs a **resolution reason**
     (`other` also needs a note). Closed alerts reopen to `in_progress` through a separate
     endpoint that needs a reason. A reopened alert is open again, so the detection engine
     will merge new evidence into it; a closed alert is still never touched by detection.
   - Incidents: `open → investigating ⇄ contained → resolved → closed`. Resolving needs
     structured resolution details, closing needs a note, a case cannot be closed without
     being resolved first, and moving backwards from `resolved` needs a reason. **Reopening
     a `closed` incident is admin-only** (analysts get `403`, audited). Closed incidents are
     otherwise immutable (no edits, notes, assignment or link changes).
   - "Contained" is a label an analyst sets. SOC-Lite itself never contains anything
     (ADR-0003).
4. **One append-only `activity` collection** holds notes and action history for both
   alerts and incidents (`target_type`, `target_id`). History is not embedded in the alert
   or incident, so documents stay small, detection merges never contend with it, and notes
   can be paged. Audit logs are separate and record *that* something happened (never the
   note text); the activity feed is what analysts read.
5. **Assignment** is limited to active `analyst` and `admin` users, checked on every
   assignment. A minimal directory (`GET /users/assignable`: id, username, role) is open to
   analysts and above so they can pick an assignee without receiving the admin-only user
   list. Existing assignments are kept if a user is later deactivated; they can be
   reassigned. The assignee's username is stored alongside the id so lists need no join.
6. **Incident references** (`INC-0001`) come from an atomic counter document. Gaps are
   possible after a failed create; numbers are never reused. Creation is all-or-nothing:
   if any step after the insert fails (a concurrent request claims one of the alerts, a
   database error, an error while reading the result), the incident, its links and every
   history entry written so far are removed before the error propagates (MongoDB
   transactions are not available on the standalone deployment). Linking alerts to an
   existing incident and unlinking one follow the same rule: a failure after the link change
   restores the links and discards the history written so far. Each linking call tags
   its links with a batch id and only ever rolls back that batch, so two requests in the
   same millisecond cannot remove each other's links.
7. **No automatic grouping** of alerts into incidents yet; the roadmap's auto-grouping
   (Day 21) remains open. Incident severity defaults to the highest alert severity and
   priority is derived from severity unless supplied.
8. **Frontend sign-in with an in-memory token (Review).** The access token lives only in
   JavaScript memory (never `localStorage`, `sessionStorage` or cookies), so an XSS bug
   cannot read it from storage. The cost: a page reload signs the user out, because the
   backend has no refresh-token endpoint yet (ADR-0008 deferred it). Silent refresh and
   route-wide protection remain the Day 8 roadmap item. A `401` on an authenticated request
   signs the user out and empties the query cache. Roles in the UI only hide controls; the
   API enforces them.
9. **Audit is best-effort, as on Day 5**: an audit-store outage is logged but does not fail
   the request. Activity history is not best-effort: if it cannot be written the request
   fails, after the state change has been applied. A retry is safe because every change is
   a validated transition.

10. **Closed-incident protection is write-then-verify.** MongoDB (standalone) has no
    transactions, and notes/links live in other collections, so a status check before the write
    is not enough. Link, unlink and note writes are followed by an atomic update that matches
    only if the incident is not closed; if it matches nothing, the write is undone (links
    removed or restored, the note discarded through a compensation-only repository method) and
    the request fails with `409`. The status check up front remains for clear, early errors.
    Compensation runs shielded from cancellation, and every step is independent: a failing
    step is logged (`incident.cleanup_failed`) and neither skips the remaining steps nor
    replaces the error being reported.
11. **An incident holds at most 500 alerts.** The cap is checked after the insert, so concurrent
    requests cannot both slip under it; the detail view therefore always lists every link, and
    `alert_count` is read from the database rather than from the listed page.
12. **Authorization before the service's checks** for closed incidents: a non-admin is refused
    and audited before the transition or reopen reason is examined. Schema validation of the
    body still happens first, during request parsing (`422`, not audited).

## Consequences

- Analysts get a complete, tested workflow, and every action is attributable.
- The stricter one-incident-per-alert rule may need relaxing; the cost is one index.
- The `alerts` collection gains optional fields (`assignee_id`, `assignee_username`,
  `acknowledged_at/by`, `resolution`); existing documents remain valid and detection
  fingerprints, evidence links and deduplication are unchanged.
- The dashboard still uses sample data; only Alerts and Incidents are live.
- Known limitation: no bulk operations, no SLA timers, no incident auto-grouping, and
  reloading the page requires signing in again.

## Alternatives considered

- **Embedding notes/history in the alert document**: simpler reads, but unbounded growth and
  contention with detection merges.
- **Many-to-many alert/incident links**: more flexible, but the "duplicate relationship"
  requirement and the UI become ambiguous.
- **Storing the token in `localStorage`**: survives reloads but is readable by any script
  that runs on the page.
- **Multi-document transactions for incident creation**: not available on the standalone
  MongoDB used here; compensating cleanup is used instead.
