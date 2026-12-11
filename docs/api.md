# API Design

> **Where to look.** [api-reference.md](api-reference.md) is the **canonical endpoint reference**:
> every route, role, request/response field, limit and status code. This file covers the **design
> and conventions** behind it (why the API looks the way it does, cross-cutting rules, what is
> deliberately not built). It does not repeat endpoint tables; where a detail matters for a single
> endpoint, follow the link. For the live schema in a development environment use `/docs` and
> `/openapi.json` (disabled when `SOC_ENVIRONMENT=production`; see
> [api-reference.md, section 2.1](api-reference.md#21-base-path-openapi-and-interactive-docs)).

> Status: the API designed on Day 1 is implemented, apart from the items under
> [Not built or planned](#not-built-or-planned). Day 5 deviations from the original design are in
> [ADR-0008](adr/0008-day5-backend-core-decisions.md). The 67 implemented operations are listed in
> [api-reference.md, section 1](api-reference.md#1-summary-of-all-endpoints).

Base path: `/api/v1` (setting `SOC_API_V1_PREFIX`). The liveness and readiness probes `/health`
and `/ready` are the only routes outside it.

## Conventions

| Topic | Convention |
|---|---|
| Format | JSON; `snake_case` fields |
| Time | ISO-8601. Responses are UTC (`2026-11-26T10:00:00Z`); inputs must carry a timezone (an offset is accepted and converted to UTC); a naive timestamp is `422` |
| IDs | string (`ObjectId` hex, 24 lowercase hex characters). A malformed id in a path is `404`, never `422` or `500` |
| Auth | `Authorization: Bearer <access_token>` for people; `X-API-Key` for `POST /ingest/events` only; a refresh cookie for `/auth/refresh` and `/auth/logout` only ([details](api-reference.md#22-authentication)) |
| Pagination | cursor (keyset) based: `?limit=50&cursor=<opaque>` returns `{items, next_cursor}`; `limit` 1 to 200, default 50; no total count ([details](api-reference.md#25-pagination)) |
| Sorting | `?sort=` with an allow-list of two values per endpoint (the default newest-first field, or its ascending form); a cursor is only valid for the sort order it was issued for |
| Filtering | allow-listed query parameters only; unknown parameters are `422`; equality or anchored ranges, never patterns or free text ([details](api-reference.md#26-filtering-and-time-ranges)) |
| Errors | RFC 7807 `application/problem+json` |
| Request ID | `X-Request-ID` is echoed when it is 1 to 64 characters of `A-Za-z0-9._-`, otherwise generated (32 hex characters); it appears in every error body, access log line and audit record |
| Versioning | URL prefix `/api/v1` |
| Caching | none: no ETag or conditional requests; `Cache-Control: no-store` on credential-bearing responses and the stream |

### Error format

```json
{
  "type": "https://soc-lite.local/problems/validation-error",
  "title": "Validation failed",
  "status": 422,
  "detail": "Input should be less than or equal to 200",
  "instance": "/api/v1/events",
  "request_id": "3f2a9c1e5b7d4e8a9c0b1d2e3f4a5b6c",
  "errors": [{"loc": ["query", "limit"], "msg": "Input should be less than or equal to 200"}]
}
```

`type` is an identifier URI built from a slug (`validation-error`, `unauthorized`,
`permission-denied`, `not-found`, `conflict`, `payload-too-large`, `rate-limited`,
`service-unavailable`, `internal-error`, or the lower-cased HTTP phrase for framework errors); it
is not a served page. `errors` is present for validation failures only and never echoes submitted
values. Unexpected exceptions return a generic `500` with no internals. The full status-code
table, and the responses that are **not** problem documents (`/ready` `503`, the ingestion result
body, the SSE stream), are in [api-reference.md, section 2.4](api-reference.md#24-errors-rfc-7807).

## Roles

Roles are hierarchical (`viewer` < `analyst` < `admin`); a route requiring a role accepts every
higher one. The role is re-read from the database on every request, so demotion or deactivation
takes effect immediately.

| Role | Can |
|---|---|
| `viewer` | read dashboard, events, alerts, incidents, rules, ML status, playbooks and executions; open the live stream |
| `analyst` | viewer + investigate: acknowledge, assign, annotate, resolve and reopen alerts; create and change incidents (resolve, close); give ML feedback; request and run simulated playbook executions and cancel their own; read sources and the assignable-user list |
| `admin` | analyst + manage users, API keys, sources and their keys, detection rules and playbooks; trigger detection, correlation and ML runs; approve or reject simulated executions; reopen closed incidents; read the audit log |

There is no endpoint to train, upload or activate an ML model (the operator CLI does that) and no
simulator endpoint. Per-endpoint roles are in the
[summary table](api-reference.md#1-summary-of-all-endpoints).

## Design notes by area

Each area's endpoints, schemas and status codes are in [api-reference.md](api-reference.md); this
section records the intent.

### System, auth, users

- `/health` (liveness) never touches the database; `/ready` runs the registered checks and answers
  `503` when one fails. With no database configured it reports `ready` with no checks.
- There is **no public registration**. The first admin is created with
  `python -m app.cli create-admin`; further users come from `POST /users` (admin).
- Login returns the access token in the body and the refresh token only in an `HttpOnly`,
  `SameSite=Strict` cookie scoped to `/api/v1/auth`. Refresh rotates the token with reuse
  detection and an absolute family lifetime ([ADR-0004](adr/0004-jwt-with-rotating-refresh-tokens.md),
  [ADR-0011](adr/0011-refresh-token-implementation.md)). The two cookie-authenticated routes need
  `X-Requested-With: soc-lite` and an allow-listed `Origin` (`403` otherwise).
- `401` responses carry `WWW-Authenticate: Bearer` (`ApiKey` for ingestion). Login gives the same
  `401` for an unknown user, a wrong password, an inactive account and a locked one; by default
  five consecutive failures lock the account for 15 minutes (`SOC_LOGIN_MAX_FAILURES`,
  `SOC_LOGIN_LOCKOUT_MINUTES`). Passwords: 12 to 128 characters, not on the common list, not
  containing the username.
- User updates protect the last active administrator and forbid an admin demoting or deactivating
  themself (`409`). A password change, role change, deactivation or reactivation revokes the
  user's sessions.

### Sources, API keys, ingestion

- Ingestion is machine-to-machine and separate from user auth: one endpoint,
  `POST /ingest/events`, one header (`X-API-Key`), one scope (`ingest:write`). A key can do nothing
  else. Keys are shown once and stored only as a SHA-256 hash.
- Sources ([integrations.md](integrations.md)) are the registered identity of a sender: a key bound
  to a source stamps events with it, enforces its `allowed_apps` (stored lower-case, de-duplicated)
  and stops working when the source is disabled; rotation gives the old key a bounded grace period
  (0 to 168 hours).
- Batches are validated event by event, so one bad event does not sink the batch. The status code
  is derived from the counts: `201` all stored (or duplicate), `207` partial, `422` none valid,
  `503` none could be stored. Idempotency is a client `fingerprint`, unique per API key. Raw-line
  parsing is **not** an API feature: it happens in the collectors, which send structured events
  ([collectors.md](collectors.md)). Field rules, limits, rate limiting and the full status table
  are in [api-reference.md, section 8](api-reference.md#8-ingestion); the contract for an external
  web application is [ecommerce-integration-contract.md](ecommerce-integration-contract.md).
- Limits: 64 KiB for every request body except ingestion (1 MiB and 500 events per batch by
  default), `429` with `Retry-After` for the per-IP login/refresh limits, the per-IP failed-key
  limit and the per-key event rate. All limiters are in memory, per process
  ([api-reference.md, section 2.7](api-reference.md#27-rate-limits-and-body-size-limits)).

### Events and audit

- Events are append-only; search is by allow-listed filters plus keyset pagination, with no
  free-text search and no count. The web and `username` filters read `metadata.*`, which no index
  serves on its own, so they require `from` and a window of at most 7 days (`422` otherwise); they
  are exact or anchored-prefix matches, never regular expressions, and all but `username` imply
  `category=web` ([ADR-0016](adr/0016-operator-visibility.md)).
- Events may carry optional `metadata` keys that rules read: `username`, `status_code` and, for web
  events, `method`, `path` and `user_agent` (and `reason` for the e-commerce rules). Without them
  the rules that need them ignore the event. The rules are described in
  [detection-rules.md](detection-rules.md) and
  [ecommerce-detection-coverage.md](ecommerce-detection-coverage.md).
- The audit log is read-only over the API (`GET /audit`, admin), equality filters only. `details`
  is sanitised on write and on read, and a first-page query is itself audited as `audit.read`.

### Detection, alerts, incidents

- Rules are defined in code; the API reads them, enables/disables them and tunes their bounded
  parameters (`PATCH /rules/{key}`, merged and validated against the rule's own model;
  `params_schema` in the response is the generated JSON Schema, informational). `GET /rules` is
  authoritative for the keys; the catalogue is in [detection-rules.md](detection-rules.md).
  Thresholds are provisional ([ADR-0015](adr/0015-nginx-collector.md)).
- `POST /detection/run` is synchronous, serialised by a process-local lock (`409` when a run is in
  progress, see [day11-reliability.md](day11-reliability.md)), deduplicates alerts by fingerprint,
  does not re-raise alerts an analyst closed, and takes no action beyond writing alerts.
- Alert and incident changes go through explicit status machines (invalid moves are `409`), are
  recorded in the case's history and in the audit log, and never modify what the engine recorded.
  Concurrent edits are detected with compare-and-set (`409`, reload and retry). An alert belongs to
  at most one incident; incident creation and linking are all-or-nothing
  ([ADR-0010](adr/0010-day7-alert-and-incident-management.md),
  [ADR-0018](adr/0018-incident-auto-grouping.md), [alerts-and-incidents.md](alerts-and-incidents.md)).
- ML is advisory ([ADR-0006](adr/0006-isolation-forest-anomaly-detection.md),
  [ml-anomaly-detection.md](ml-anomaly-detection.md)): `POST /ml/run` returns `202` and runs in the
  background; ML alerts are ordinary alerts with `source: "ml"` and an `ml` explanation block, and
  an analyst's verdict never changes the model.
- Bulk operations are not implemented.

### Response (simulated)

[ADR-0003](adr/0003-simulated-response-only.md) and
[ADR-0019](adr/0019-simulated-response-playbooks.md): every action is a simulation. Executions
state `simulated: true` and `real_world_effect: "none"` on the record and on every step result.
The workflow is request (analyst), approve or reject (admin; never your own request unless
`SOC_RESPONSE_ALLOW_SELF_APPROVAL` is on), run (analyst, synchronous), cancel (requester or admin).
Playbook edits are optimistically locked with `expected_version`, and past executions keep the
definition they started with. Request and response shapes are pinned by
`backend/tests/contract_shapes/response_playbooks.json`; see also
[response-playbooks.md](response-playbooks.md).

### Dashboard and realtime

- Dashboard endpoints are read-only aggregates over a fixed trailing 24-hour window with no range
  parameters. Every figure is computed from stored data; a metric the data cannot support is
  returned as unavailable with a reason, never estimated. `previous` is `null` where history is
  not stored.
- Realtime is **Server-Sent Events**, not WebSocket
  ([ADR-0012](adr/0012-realtime-sse-invalidation.md)). `GET /stream` carries invalidation hints
  only, never data; the browser refetches over REST, so authorization stays in one place. The
  earlier design (`POST /realtime/ticket` and `WS /ws/stream`) was not built and is not planned.

## Not built or planned

These appeared in the original design and do **not** exist; do not call them.

| Item | State |
|---|---|
| `POST /ingest/logs` (raw-line parsing) | not built; parsing lives in the collectors, which send structured events to `/ingest/events` |
| `GET /ingest/sources`, `GET /ingest/stats` | not built; source health is on `GET /sources` |
| `DELETE /users/{id}` | not built; deactivate with `PATCH /users/{id}` |
| `GET /dashboard/mitre`, dashboard `rule`/`technique` top fields, timeseries `interval`/`from`/`to` | not built; [api-reference.md, section 16](api-reference.md#16-dashboard) lists what exists |
| Simulator (`/simulator/*`) | not built; see [simulation.md](simulation.md) |
| `/realtime/ticket`, `/ws/stream` | replaced by SSE, not planned |
| Model upload, training or activation over HTTP | deliberately absent (operator CLI only) |
