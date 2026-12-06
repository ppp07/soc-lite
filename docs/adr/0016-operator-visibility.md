# 0016. Operator visibility: audit read API, event filters, operator UI and secret handling

- Status: Accepted (approved by the owner on 2026-12-06; backend parts implemented in Day 14 Stage 1, UI in Stages 2 to 5)
- Date: 2026-12-06

## Context

Days 12 and 13 deliver real authentication and web events, but an operator can still only see alerts
and incidents. Events, Rules, Sources, Administration and Audit are placeholder pages although the
events, rules, sources, users and API-key endpoints exist, and `audit_logs` is written but cannot be
read (`AuditRepository` exposes `insert` only). Day 13's lab showed the `web.*` thresholds need
per-site tuning, which in practice needs a Rules page and a way to inspect the events behind an alert.

Verified against the code at `c07c301` (details: [day14-operator-visibility.md](../day14-operator-visibility.md)):
the frontend has Zod schemas only for alerts, incidents, dashboard and workflow; nothing yet describes
events, sources, rules, users or API keys. Everything below is additive: no existing field, route or
status code changes meaning, and no detection threshold or collector behaviour changes.

## Decision

### 1. Audit read API (admin only)

`GET /api/v1/audit`, behind `require_role(Role.ADMIN)`. Viewers and analysts get `403`, and that denial is
already audited as `authz.denied`. There is no write, update or delete route, and the repository stays
append-only: a separate read method is added; `insert` is unchanged.

Allow-listed query model (`extra="forbid"`, unknown parameters are `422`, as for events and alerts):

| Parameter | Type |
|---|---|
| `actor_id` | 24-hex user id or the literal `system` |
| `action` | identifier pattern `[a-z0-9_.]{1,64}` (not the enum, see Stage 1 refinements) |
| `outcome` | `success`, `failure` or `denied` |
| `target_type`, `target_id` | pattern-constrained identifiers |
| `ip` | validated IPv4 or IPv6 |
| `request_id` | pattern-constrained |
| `from`, `to` | timezone-aware; `from` inclusive, `to` exclusive, `from < to` |
| `sort` | `-ts` (default) or `ts` |
| `limit`, `cursor` | `1..200` (default 50), opaque cursor of at most 200 characters |

No free-text search. Every filter is an equality or range on a typed value; no user-supplied dict or
regex reaches a query.

Response items are built from an explicit allow-list (`id`, `ts`, `actor_id`, `actor_role`, `action`,
`outcome`, `target_type`, `target_id`, `ip`, `request_id`, `details`). `action` is a plain string, not the
enum, so an old record whose action was later renamed still renders instead of failing validation.
`details` is **sanitized again on read** with `sanitize_details` and capped in size, as defence in depth
for records written before a rule was tightened. The UI resolves `actor_id` to a username from the admin
users list; the API does not join.

### 2. Cursor pagination

Keyset pagination reusing `app/common/pagination.py` (`(timestamp, _id)`, strict decoding, `422` on a
malformed cursor or on a cursor issued for the other sort order). No offsets, no total count (a
`countDocuments` over a growing collection is the wrong cost); the UI shows "more available" only.
Indexes: the existing `ts`, `actor_ts` and `action_ts` do not end in `_id`, so a filtered keyset query
would sort in memory. Stage 1 adds `(ts, _id)`, `(actor_id, ts, _id)` and `(action, ts, _id)`, plus three
lookups that were measured to scan the whole collection (see Stage 1 refinements). All additive; the old
indexes are now redundant and are dropped in a later cleanup, not now.

### 3. Are audit reads themselves recorded?

**Yes, bounded so it cannot recurse or flood.** A new action `audit.read` is written when an admin
**starts** a query, that is, a request **without** a cursor. Later pages of the same query are the same
access and write nothing.

- The record is written **after** the read completes, and the read cannot return it. A read causes at
  most one write; a write never causes a read. There is no chain.
- `details` carries only the filter names and values that were used (never free text, there is none) and
  the number of rows returned. Never the rows.
- Best effort, exactly like every other audit write: a failed write is logged and never blocks the read.
- The Audit page does **no** background polling, `refetchOnWindowFocus` is off for its queries and the
  SSE stream has no audit topic, so an open page does not generate records on its own. Only a deliberate
  query or filter change does.
- Reads by non-admins are `authz.denied` (existing behaviour). Reading events, rules, sources or users
  is **not** audited: it is high volume and those pages hold no more than the data their role may
  already read.

Approved by the owner. `details` stores only the validated filter values and the row count, with the actor,
timestamp and request ID in the record's own fields.

### 4. Events API filter additions

All additive and optional; defaults keep today's behaviour.

| Parameter | Matches | Notes |
|---|---|---|
| `method` | `metadata.method` | upper-case HTTP method token, pattern-constrained |
| `status_code` | `metadata.status_code` | integer `100..599` |
| `status_class` | range on `metadata.status_code` | `1..5`, mutually exclusive with `status_code` |
| `path` | `metadata.path`, exact | at most 2048 characters |
| `path_prefix` | `metadata.path`, prefix | anchored range query (`>= prefix`, `< prefix + "￿"`), **never** `$regex` |
| `host` | `metadata.host`, exact | |
| `username` | `metadata.username`, exact | already the convention authentication rules read |

Rules for these "metadata filters":

1. Any of them **requires `from`** and a window no longer than **7 days**; otherwise `422` with a clear
   message. The UI defaults to the last 24 hours.
2. `method`, `status_code`, `status_class`, `path`, `path_prefix` and `host` imply `category=web`; a
   conflicting `category` is `422`. `username` implies nothing (authentication and web events both use it).
3. **No** free-text or contains search, no `$text`, no `$regex`. A contains search over attacker-controlled
   text is the standard ReDoS and full-scan risk; revisit with a text index only if operators need it.
4. Still no total count; `limit` stays at most 200.
5. `raw` stays out of list responses (detail view only, as today) and the UI renders every event field,
   `raw` and `description` included, as text, never HTML.

Index and query-cost analysis, the decision rule and the measurements are in
[day14-operator-visibility.md](../day14-operator-visibility.md#index-and-query-cost-analysis).

### 5. UI scope and role-based access

Five pages. The API is the authority; the UI hides what a role cannot do as a convenience only, and every
new route is added to the spec-driven route-security and RBAC-matrix tests.

| Page | Route | Visible to | Capabilities |
|---|---|---|---|
| Events | `/events` | viewer and above | search, filter, detail drawer with `raw`; read-only |
| Rules | `/rules` | viewer and above | read for all; enable/disable and edit parameters for admins (`PATCH /rules/{key}`, already audited) |
| Sources | `/sources` (new route) | analyst and above | list with health for analysts; create, edit, enable/disable, issue and rotate keys for admins |
| Administration | `/admin` | admin | users (create, role, active, email, password reset) and the API-key list (create, revoke) |
| Audit | `/audit` | admin | filtered, cursor-paginated read-only view |

Rule parameter forms are generated from a **server-supplied JSON Schema** (`params_schema`, additive on
`RuleOut`, produced from each rule's existing pydantic `params_model`) so bounds are never copied by hand
and cannot drift. Forms add no client-only limits the server does not have; the server still validates.
The three `web.*` rules show their provisional-threshold warning, taken from
[day13-nginx-lab.md](../day13-nginx-lab.md). **Defaults are not changed.**

Out of scope for Day 14: bulk alert actions, a MITRE heatmap, a live feed, topbar search and time-range,
the Response page, browser end-to-end tests, retention controls for the audit log.

### 6. One-time API-key display and secret handling

An API key's full value exists in exactly three responses: `POST /api-keys`, `POST /sources/{id}/keys` and
`POST /sources/{id}/keys/{key_id}/rotate` (all already `Cache-Control: no-store`). Rules, enforced by tests:

1. **Ephemeral state only.** The value lives in one component's state for the lifetime of the dialog. It is
   never written to the TanStack Query cache (the mutation uses `gcTime: 0` and the result is moved into
   component state, then the mutation is `reset()`), to `localStorage`, `sessionStorage`, cookies,
   IndexedDB, the URL, router state or history state, a `data-` attribute, or any log or error report.
2. **Never re-shown.** Lists show `key_prefix`, name, scopes, last use, expiry and revoked state only. Losing
   the value means issuing a new key.
3. **Deliberate dismissal.** The dialog is modal, has no backdrop dismissal and requires an explicit
   "I have stored this key" action. It is cleared on close, on unmount, on navigation, on sign-out and
   after two minutes of inactivity.
4. **Copy is explicit.** A copy button using the Clipboard API, with a visible result. No auto-copy. The
   field is read-only, `autocomplete="off"` and excluded from any session recording.
5. **Errors never echo secrets.** Error messages are built from the problem+json `title` and field names,
   never from request or response bodies.
6. **Rotation** shows the new key once and states when the old key stops working (`expires_at`,
   `grace_hours` default 24, at most 168).
7. **Passwords** entered by an admin (create user, reset password) use `autocomplete="new-password"`, are
   cleared after submission, are never placed in query keys or state outside the form, and are never
   displayed back.
8. **Backend.** `ApiKeyCreated.api_key` keeps `Field(repr=False)`; Stage 1 re-checks that no request or
   response logger records bodies, and that audit `details` never contain a key (the sanitizer already
   drops any key whose name contains `key`, `token`, `secret`, `password`, `hash` or `authorization`).

Tests required by this section: after creating and dismissing a key, a scan of the query cache, both web
storages, `document.cookie`, `location` and captured console output finds no part of the value; the
value is absent from the DOM after dismissal.

## Stage 1 refinements (implementation findings)

- **Audit `action` filter is a pattern, not the enum.** A record written under a since-renamed action must
  stay filterable, and the response already returns `action` as a plain string. The value is still matched
  by equality and constrained to `[a-z0-9_.]{1,64}`; `auth.login` never matches `auth.login.failure`.
- **Indexes measured, then adopted by the decision rule** (300,000 events and 200,000 audit records on a
  disposable MongoDB; [results](../day14-operator-visibility.md#measured-results-stage-1)). Events:
  `web_status_ts_id` and `web_path_ts_id` (both partial on `category: "web"`) and `username_ts_id` (partial on
  the field existing). Audit: `ts_id`, `actor_ts_id`, `action_ts_id`, `target_ts_id`, `ip_ts_id` and
  `request_id`. Not added: `method`, `host`, `outcome` and `status_class`, which the rule did not justify.
- **`audit.read` is written by the route, after the read, only when there is no cursor.** The service method
  `record_read` is best effort like every audit write.
- **`params_schema` is informational.** Cross-field rules (strictly increasing severity tiers) are not
  expressible in the generated schema and stay server-side; unknown parameters are refused by the server
  whatever the schema says.
- **`allowed_apps` normalisation** (a separate change): entries are lower-cased, trimmed, de-duplicated and
  held to the event `source_app` pattern; ingestion also compares case-insensitively so sources saved
  before the change keep working.
- **Contract tests** record field names and JSON types of 14 operator-page responses from the real API in
  `backend/tests/contract_shapes/operator_pages.json`, and check them against the OpenAPI document. The
  snapshot holds no values, ids or secrets.

## Consequences

- Operators can inspect events, tune the web rules and manage sources, keys and users from the UI, and
  review administrative actions. This closes the "audit records are written but unreadable" gap.
- Backend changes are small and additive: one router, one read method, one new audit action, new event
  filters, one `params_schema` field and a few indexes. No change to ingestion, detection, ML, the
  collector or any threshold.
- New write-path cost: each added index slows ingestion slightly. Hence the measured, rule-based approach
  to events indexes below rather than adding them speculatively.
- An audit read is now itself evidence (who looked at what), at the price of one small write per query.
- The audit collection still has no retention policy; it remains append-only and unbounded. Unauthenticated
  failures (`auth.login.failure`, `apikey.auth.failure`) can grow it. Retention is deliberately not decided
  here (see Alternatives); it is a known gap.
- The frontend needs new Zod schemas for these areas (none exist) and must not reuse `page()` for lists the
  API returns unpaginated (sources, users, rules, API keys).

## Outcome (Stage 6 review)

Implemented as decided. Deviations and findings from the closing review:

- Audit reads are recorded once per search started without a cursor, after the read, best effort, with the
  validated filters and row count; verified end to end (`test_admin_audit_trail.py`: 130 records, three pages,
  one `audit.read`; refused reads record none). The Audit page enforces the other half: no polling and no
  refetch on focus, reconnect or mount, so an open page writes nothing.
- Role inventory: `test_full_rbac_inventory.py` pins the minimum role of every non-public operation in the
  OpenAPI document (not only the five pages), so a new route cannot ship without a decision.
- Two interface defects found by the cross-page smoke test and fixed: the Administration page's table of
  keys without a source overflowed a 390 px screen, and actor links in the Audit table were distinguished from
  surrounding text by colour only.
- Still open, as decided: no audit retention, no export, no free-text search.

## Alternatives considered

- **Do not audit reads.** Simpler, no write per query. Rejected as the default because the audit log is
  the one place a reviewer would look, and reading it is sensitive. Kept as an owner decision.
- **Audit every page and every poll.** Rejected: an open page would write records forever and the page
  would show its own noise.
- **Free-text event search (`$regex` or `$text`).** Rejected for Day 14: ReDoS and full-scan risk over
  attacker-controlled text. Exact and prefix filters cover the Day 13 investigation workflow.
- **Hand-written rule parameter forms.** Rejected: duplicates the server's bounds and drifts. The server
  JSON Schema is the single source.
- **Putting Sources under Administration.** Rejected: the API already lets analysts read sources and
  their health; a separate route keeps that without widening admin access.
- **A total count in list responses.** Rejected: unbounded `count` cost; keyset pagination does not need it.
- **An audit retention/TTL policy now.** Deferred: it is a data-governance decision for the owner, and a TTL
  on an append-only security log should not be added as a side effect of a UI milestone.
