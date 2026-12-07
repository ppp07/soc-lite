# 0018. Incident auto-grouping

- Status: Accepted
- Date: 2026-12-07

## Context

Detection produces many alerts, several of which describe one event chain (a brute-force burst,
then a success from the same address, then a login from a new country). Until Day 15 grouping was
manual ([ADR-0010](0010-day7-alert-and-incident-management.md)). The constraints: no schema
migration, no transactions assumed (the document store is used without multi-document transactions
elsewhere), deterministic and explainable results, nothing acts outside SOC-Lite
([ADR-0003](0003-simulated-response-only.md)), and the existing incident lifecycle and RBAC stay.

## Decision

### Correlation rule

Two alerts are *related* only if **both** hold:

1. they share an **entity**: a source IP, or an account name that is not generic (`root`, `admin`,
   `ubuntu`, ... are attacked everywhere, so sharing one is not evidence of a common actor); loopback,
   unspecified and multicast addresses never count; and
2. their time ranges are at most `SOC_INCIDENT_CORRELATION_WINDOW_SECONDS` apart (default 1 hour;
   overlapping ranges have gap 0).

Time proximity alone never groups anything. The rule key is not a signal (an alert raised by a
different rule for the same IP is exactly what should group); rule families are used only as a
*weak* guard below. Alerts do not carry an event category, so category is not used.

**Core and supporting alerts.** An alert is *core* if its severity is at least `SOC_INCIDENT_MIN_SEVERITY`
(default medium) and its rule is not weak (`events.high_volume`, `ml.anomaly`,
`auth.repeated_failed_login`). Only core alerts start an incident and count toward the threshold;
*supporting* alerts join a group (or incident) that already has related core evidence and never bridge
two groups.

**When an incident is created.** A connected group of core alerts becomes an incident when it has at
least `SOC_INCIDENT_MIN_ALERTS` (default 2) core alerts, or one core alert at or above
`SOC_INCIDENT_SOLO_MIN_SEVERITY` (default high). Groups are connected components over the "related"
relation (chains group transitively; each member records the alert that pulled it in). One incident
holds at most 500 alerts (the existing cap); the remainder is handled on the next run.

**Determinism.** Pure planner (`incidents/correlation.py`): no I/O, clock or randomness; inputs are
processed in (first_seen, id) order and ties break by id or reference. Property-tested against input
order.

### Explainability

Every automatic link stores why: `role` (seed, related, supporting, attached), the alert id or
incident reference it matched, the shared signals and the gap in seconds, on the `incident_alerts`
document. The incident detail API returns them as `correlation`; the UI shows them per alert, with
links to the alert and to Events filtered by the IP and the alert's time span. Incidents created
automatically are labelled (`origin: "auto"`, `created_by: "system"`). Nothing is presented as a verdict.

### Attaching to existing incidents

Later alerts join an existing **automatic** incident when they match its entities and time range
(newest matching incident wins, then lowest reference). Analyst-created (manual) incidents never
receive automatic alerts. Incident entities and alert time range are refreshed from the links;
severity escalates only while it still equals the value the correlator last set, so an analyst's
severity edit is never overwritten.

### Lifecycle and what happens after resolution

The existing machine is kept (open, investigating, contained, resolved, closed; reopen edges
`resolved/closed -> investigating`), so no new status is added; "reopened" is the existing activity
kind and audit action.

| Matching alert arrives when the incident is | Result |
|---|---|
| open / investigating / contained | attached |
| resolved, within `SOC_INCIDENT_REOPEN_WINDOW_SECONDS` (default 24 h) | attached and **reopened to investigating** (compare-and-set on `resolved`; resolution fields cleared as in a manual reopen; history and audit say it was automatic). Only a *core* alert reopens |
| resolved for longer, or reopening disabled (`0`) | a **new** incident is created that records `related_reference` (the earlier one) |
| closed | never touched; a new incident with `related_reference` |

### Idempotency and concurrency (no transactions)

* An alert has at most one incident: the unique index on `incident_alerts.alert_id` (ADR-0010). Linked
  and excluded alerts are never candidates, so re-running changes nothing.
* **Claim first, create second.** A new incident's alerts are claimed by inserting their links under a
  pre-generated incident id; the incident document is inserted afterwards. Two runs racing for the same
  alerts: the loser's insert hits the unique index, its partial links are removed, it counts a
  `conflict` and moves on; the next run attaches whatever is still unlinked. A duplicate incident is
  never visible. If the incident insert fails, the claim is released.
* **Closed guard.** After attaching, an atomic `touch_unless_closed` check runs; if the incident was
  closed meanwhile, the links are removed and nothing else changed.
* One run at a time per process (lock; `409` for the on-demand endpoint); across processes the unique
  index is the guard. Reference numbers can have gaps after a conflict.
* A failure in one group or attachment is logged and counted (`errors`); the others still apply.

### Triggers

After each scheduled detection run when `SOC_INCIDENT_CORRELATION_ENABLED=true` (default **false** in
code, **true** in Compose, as for the detection interval); on demand with `POST /incidents/correlate`
(admin, audited as `incident.correlate`, works regardless of the flag) and
`python -m app.cli correlate`. Scans are bounded: open alerts seen within
`SOC_INCIDENT_CORRELATION_LOOKBACK_SECONDS` (default 24 h), at most `SOC_INCIDENT_MAX_ALERTS_PER_RUN`
(default 2,000; truncation is reported).

### Analyst override

Analysts can inspect, assign, change status, resolve, edit, add notes and **unlink** alerts exactly as
for manual incidents (RBAC unchanged: viewer reads, analyst changes, admin reopens closed incidents and
runs correlation). Unlinking an *automatically* linked alert records it in `correlation_exclusions`
(unique index), so the next run does not put it back; the audit record says it was excluded. Manual
linking is unaffected. Linking an alert manually to an automatic incident is allowed and is shown as
manual.

### Audit and history

New audit actions: `incident.auto_create`, `incident.auto_link`, `incident.auto_reopen` (actor
`system`) and `incident.correlate` (admin run). Incident and alert history entries made by SOC-Lite are
attributed to `system`, never to a user.

### Schema impact

No migration. Incident documents gain optional fields (`origin`, `entities`, `first_alert_at`,
`last_alert_at`, `auto_severity`, `related_reference`); absent means a manual incident. `incident_alerts`
gains optional `method` and `correlation`. One new collection (`correlation_exclusions`) and two indexes
(`incidents.origin_last_alert`, `alerts.status_last_seen`). API responses gain fields only.

## Alternatives considered

* **Group by rule + entity only (existing dedup).** Already done by alert deduplication; the point
  here is *across* rules.
* **Time-window-only clustering.** Rejected: unrelated activity is concurrent in any busy system.
* **Multi-document transactions.** Not assumed available (standalone MongoDB); the claim-first scheme
  achieves the same safety with the existing unique index.
* **Merging incidents when two groups connect.** Rejected for now: it rewrites analyst-visible history.
  An alert that matches several incidents joins the newest and the ambiguity is not hidden: both
  incidents remain and the analyst can link manually.
* **Attaching to manual incidents.** Rejected: an analyst's curated case should not change silently.
* **Auto-closing or auto-resolving.** Rejected: resolution always needs an analyst's details.

## Limitations

* Shared NAT/proxy addresses and shared accounts can group unrelated activity; generic account names are
  excluded, shared IPs are not. Tune the window and thresholds.
* Grouping depends on alerts' `entities`; rules that record no IP or account (e.g. some volume alerts)
  are supporting at best.
* Incident entities are capped at 50 per kind; alerts merging after they were linked refresh the
  incident only when a later run attaches something to it.
* Two incidents that later turn out to be one are not merged automatically.
* The defaults are reasoned, untuned; no accuracy or false-grouping rate has been measured on real
  traffic, and none is claimed.
* Concurrent runs may leave a short window where an alert's link exists before its incident document
  does (the claim-first order); a reader would see an alert linked to an incident that is created a few
  milliseconds later.
