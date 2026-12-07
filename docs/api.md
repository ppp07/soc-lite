# API Design

> Status: **Approved design (Day 1), partly implemented.** Implemented through Day 11: auth, users, API keys, sources, ingestion, events, detection, alerts, incidents, dashboard, SSE stream and ML. Not built: `/audit`, `/ingest/logs`, the response endpoints and the simulator endpoints. Day 5 deviations are in [ADR-0008](adr/0008-day5-backend-core-decisions.md) (deviations in [ADR-0008](adr/0008-day5-backend-core-decisions.md)). Once implemented, the live OpenAPI spec is served at
> `/docs` (Swagger UI) and `/openapi.json`. This document describes intent and conventions;
> the OpenAPI spec is the source of truth for exact schemas.

Base path: `/api/v1`

## Conventions

| Topic | Convention |
|---|---|
| Format | JSON; `snake_case` fields |
| Time | ISO-8601 UTC (`2026-11-26T10:00:00Z`) |
| IDs | string (`ObjectId` hex) |
| Auth | `Authorization: Bearer <access_token>`; ingest uses `X-API-Key` |
| Pagination | cursor-based: `?limit=50&cursor=<opaque>` → `{items, next_cursor}`; `limit` max 200 |
| Sorting | `?sort=-created_at` (allow-listed fields only) |
| Errors | RFC 7807 `application/problem+json` |
| Request ID | `X-Request-ID` echoed or generated; included in errors and audit logs |
| Versioning | URL prefix `/api/v1` |

### Error format

```json
{
  "type": "https://soc-lite.local/problems/validation-error",
  "title": "Validation failed",
  "status": 422,
  "detail": "limit must be <= 200",
  "instance": "/api/v1/alerts",
  "request_id": "01JD…",
  "errors": [{"loc": ["query", "limit"], "msg": "must be <= 200"}]
}
```

## Roles

| Role | Can |
|---|---|
| `viewer` | read dashboard, events, alerts, incidents, rules |
| `analyst` | viewer + investigate and update alerts and incidents (acknowledge, assign, annotate, close, reopen alerts; create, resolve and close incidents), approve/revert response actions, run ML scoring |
| `admin` | analyst + reopen closed incidents, manage users, API keys, rules, playbooks, ML training, simulator, audit log |

## Endpoints

### System

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/health` | public | liveness |
| GET | `/ready` | public | readiness: `{"status":"ready","checks":{"mongodb":"ok"}}`; `503` when a check fails (no checks are listed when no database is configured) |
| GET | `/api/v1/health` | public | API health under the versioned prefix |

### Auth

| Method | Path | Auth | Status | Description |
|---|---|---|---|---|
| POST | `/auth/login` | public (rate-limited per IP) | **Day 5** | `{username, password}` → `{access_token, token_type, expires_in, user}`. Same `401` for unknown user, wrong password, inactive or locked account |
| GET | `/auth/me` | any | **Day 5** | current user profile |
| POST | `/auth/refresh`, `/auth/logout` | refresh cookie + CSRF headers | implemented | rotation, reuse detection, family revocation; [ADR-0011](adr/0011-refresh-token-implementation.md). Requires `Origin` (allow-listed) and `X-Requested-With: soc-lite`. `refresh` → 200 token body, 401 (cookie cleared) or 409 (concurrent; retry). `logout` → 204 |

There is **no public registration**. The first admin is created with `python -m app.cli create-admin`.
`401` responses carry `WWW-Authenticate: Bearer`. Five consecutive failed logins lock the account
for 15 minutes (the correct password is refused while locked). Passwords: 12-128 characters, not
common, not containing the username.

### Users & API keys

| Method | Path | Auth | Status |
|---|---|---|---|
| GET, POST | `/users` | admin | **Day 5** |
| GET, PATCH | `/users/{id}` | admin | **Day 5** (`PATCH`: `email`, `role`, `is_active`, `password`; an email change is audited as `user.email_change` and leaves password, role and status untouched; a duplicate email is `409`; an admin cannot demote or deactivate themself, and the last active admin is protected) |
| DELETE | `/users/{id}` | admin | planned (deactivate instead) |
| GET, POST | `/api-keys` | admin | **Day 5** (key value returned **once** on create, `Cache-Control: no-store`) |
| DELETE | `/api-keys/{id}` | admin | **Day 5** (revokes; `204`) |
| GET, POST | `/sources` | analyst+ read / admin create | external log-source registry: identity, status, `allowed_apps` (stored lower-case and de-duplicated, matching the event `source_app` pattern; Day 14), health metrics. See [integrations](integrations.md) |
| GET | `/sources/{id}` | analyst+ | one source, its metrics and key prefixes (never key values) |
| PATCH | `/sources/{id}` | admin | edit description / allow-list, enable or disable (a disabled source's keys are rejected like bad keys) |
| POST | `/sources/{id}/keys` | admin | issue an API key bound to the source (value returned once, `no-store`) |
| POST | `/sources/{id}/keys/{key_id}/rotate` | admin | issue a replacement; the old key expires after `grace_hours` (0-168, default 24) |

### Ingestion

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/ingest/events` | `X-API-Key` (`ingest:write`) | **Day 5.** Batch of structured JSON events. A key bound to a source stamps events with it, enforces its `allowed_apps`, and is refused while the source is disabled or the key is past its rotation deadline |
| POST | `/ingest/logs` | API key | **not built.** Raw-line parsing is planned on the collector side (Days 12–13), which will send structured events to `/ingest/events` |
| GET | `/ingest/sources`, `/ingest/stats` | analyst | planned |

Request: `{"events": [ {event}, ... ]}`. Each event (unknown fields rejected). For an external web application (authentication, retries, idempotency, privacy rules and e-commerce examples) see [ecommerce-integration-contract.md](ecommerce-integration-contract.md):

| Field | Rules |
|---|---|
| `timestamp` | ISO-8601 **with timezone**, normalized to UTC, year ≥ 2000, at most 5 minutes in the future |
| `category` | `authentication` \| `network` \| `web` \| `process` \| `file` \| `system` \| `other` |
| `action` | `^[a-z0-9][a-z0-9._-]{0,63}$` (lower-cased), e.g. `ssh_login` |
| `outcome` | `success` \| `failure` \| `unknown` (default) |
| `severity` | `info` \| `low` \| `medium` \| `high` \| `critical` |
| `description` | 1-1000 chars, control characters replaced by spaces |
| `source_ip`, `destination_ip` | valid IPv4/IPv6, normalized (destination optional) |
| `source_app` | `^[a-z0-9][a-z0-9._-]{0,63}$` |
| `metadata` | object: max depth 3, 50 entries, strings ≤ 1024 (control characters replaced by spaces), keys must not start with `$`, contain `.` or control characters |
| `raw` | optional string ≤ 8192 |
| `fingerprint` | optional idempotency key (`[A-Za-z0-9._:-]{1,128}`): re-sending it from the same key stores one event |

Response (`{accepted, duplicates, rejected, failed, errors:[{index, errors:[{loc, msg}]}], errors_truncated}`;
submitted values are never echoed):

| Status | Meaning |
|---|---|
| `201` | every event accepted (or recognized as a duplicate) |
| `207` | some events accepted, others rejected (`rejected`: invalid, fix first) or not stored (`failed`: storage error, safe to retry as-is); see `errors` (max 100 reported) |
| `422` | no event was valid, or the body is malformed; nothing stored |
| `503` | every valid event failed to store (`failed` > 0, `Retry-After`); resubmit |
| `401` | missing/invalid/revoked key or missing scope (`WWW-Authenticate: ApiKey`) |
| `413` | body over `SOC_INGEST_MAX_BODY_BYTES` (1 MiB) or more than `SOC_INGEST_MAX_BATCH_SIZE` (500) events |
| `429` | per-key limit (`SOC_INGEST_RATE_LIMIT_PER_MINUTE`, counted in events) or too many failed key attempts; `Retry-After` set |

All other request bodies are capped at 64 KiB (`413`).

### Events

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/events` | viewer | **Day 5.** Filters below, cursor pagination |
| GET | `/events/{id}` | viewer | **Day 5.** Includes `raw` |

`GET /events` query parameters (unknown parameters are rejected with `422`):
`severity` (repeatable), `min_severity`, `category`, `action`, `outcome`, `source_ip`,
`destination_ip`, `source_app`, `from` (inclusive), `to` (exclusive; both ISO-8601 with timezone,
`from < to`), `sort` (`-timestamp` default, or `timestamp`), `limit` (1-200, default 50) and
`cursor`. The response is `{items, next_cursor}`; `next_cursor` is `null` on the last page and a
cursor is only valid with the sort order it was issued for.

**Day 14 filters** (all optional; ADR-0016 section 4): `method` (case-insensitive HTTP method),
`status_code` (100-599), `status_class` (1-5, `4` = 400-499; not with `status_code`), `path` (exact),
`path_prefix` (starts-with, an anchored range, never a pattern; not with `path`), `host`
(case-insensitive) and `username` (exact). Rules: any of these requires `from` and a window of at most
**7 days** (`to` defaults to now), otherwise `422`; all but `username` imply `category=web` (a different
`category` is `422`); values are matched literally, so `.`, `*`, `$` and `|` carry no meaning; strings
containing control characters are `422`. There is no free-text search and no total count. Planned: `user`.

### Detection rules

**Day 6.** Rule keys: `auth.repeated_failed_login`, `auth.brute_force`,
`auth.success_after_failures`, `auth.multiple_source_ips`, `auth.unusual_source_ip`,
`events.high_volume`, `access.repeated_denied`.

**Day 13.** `web.suspicious_requests` and `web.not_found_scan` (enabled by default) and
`web.server_errors` (ships disabled), over nginx `http_request` events. Thresholds are provisional;
see [ADR-0015](adr/0015-nginx-collector.md).

| Method | Path | Auth |
|---|---|---|
| GET | `/rules` | viewer |
| GET | `/rules/{key}` | viewer |
| PATCH | `/rules/{key}` | admin: body `{enabled?, params?}`; `params` is merged into the current values and validated against that rule's bounded model (`422` otherwise; unknown fields rejected). Audited as `rule.enable` / `rule.disable` / `rule.params_update` |

Every rule in `GET /rules` and `GET /rules/{key}` also carries `params_schema` (Day 14): the JSON Schema of `params`, generated from the rule's own validated model, so a form can show the real bounds. It is informational: cross-field rules (for example that severity tiers must increase) and unknown-field rejection remain server-side, and `PATCH` still validates everything.
| POST | `/detection/run` | admin: evaluate all enabled rules now and record alerts; returns counts (`alerts_created`, `alerts_updated`, `alerts_unchanged`, `alerts_suppressed`, `rule_errors`, `detection_errors`, `scans_truncated`, `rules_skipped_incomplete_history`, `rules_skipped` (each with a `reason`: `scan_truncated`, `entity_cap_exceeded` or, for the geo rules when no GeoIP database is configured, `geoip_unavailable`), ...); success and failure are both audited as `detection.run`, and a run with `rule_errors` or `detection_errors` is audited as a failure (with those counts in the details); `409` if a run is already in progress (the lock is process-local, see [day11-reliability.md](day11-reliability.md)). Takes no action beyond writing alerts |

A rule is returned with `enabled`, `params`, `default_params`, `lookback_seconds`, its `mitre`
mapping (tactic, technique, explanation) or `mitre_unmapped_reason`, and `attack_version`.

Events may carry optional `metadata` keys that rules use: `username` (account name),
`status_code` (HTTP status) and, for web events from the nginx collector, `method`, `path` and
`user_agent` (the `web.*` rules; `method` is upper-cased, and `method_as_logged` keeps the original spelling when that changed it). Without them, the rules that need them ignore the event.

### Alerts

All alert changes need `analyst` or `admin`; viewers can read everything here. Every change is
validated against the alert status machine (invalid moves are `409`), recorded in the alert's
history and written to the audit log. Nothing here changes what the detection engine recorded
(evidence, fingerprint, counts) and nothing acts outside SOC-Lite.

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/alerts` | viewer | Filters: `severity` (repeatable), `min_severity`, `status` (repeatable), `assignee` (a user id or `unassigned`), `rule_key`, `technique_id`, `ip`, `from`/`to` (alert `created_at`, timezone required, `from < to`), `sort` (`-created_at` default, or `created_at`), `limit` (1-200), `cursor`. Unknown parameters are `422`. Response `{items, next_cursor}` |
| GET | `/alerts/{id}` | viewer | Adds `rule_params`, `details`, `window_seconds` and `evidence` (the linked events that still exist; no `raw`) |
| POST | `/alerts/{id}/acknowledge` | analyst | `new → acknowledged`; records who and when |
| POST | `/alerts/{id}/status` | analyst | Body `{status, resolution?, note?}`. Closing (`resolved`, `false_positive`) requires `resolution` (`remediated`, `benign_activity`, `duplicate`, `accepted_risk`, `rule_tuning_needed`, `test_activity`, `other`; `other` needs a `note`). A resolution on a non-closing status is `422`. A closed alert cannot be moved here: use `/reopen` |
| POST | `/alerts/{id}/reopen` | analyst | Body `{reason}`. Closed → `in_progress`; the earlier resolution stays in the history |
| PUT | `/alerts/{id}/assignee` | analyst | Body `{assignee_id}`; `null` unassigns. The assignee must be an active analyst or admin (`422` otherwise). Closed alerts cannot be reassigned (`409`). If someone else changes the assignee between your read and your write, you get `409` instead of silently overwriting them. Repeating the current assignment is a no-op |
| POST | `/alerts/{id}/notes` | analyst | Body `{text}` (1-4000 chars). `201` with the stored entry |
| GET | `/alerts/{id}/history` | viewer | Notes and actions, newest first. `limit`, `cursor` |

Alert transitions: `new → acknowledged | in_progress | resolved | false_positive`;
`acknowledged → in_progress | resolved | false_positive`; `in_progress → resolved |
false_positive`; `resolved | false_positive → in_progress` (reopen only).

Alert fields: `id`, `rule_key`, `rule_name`, `title`, `description`, `severity`,
`severity_reason` (why this level), `status`, `first_seen`, `last_seen`, `count`, `entities`
(`ips`, `users`), `mitre`, `mitre_unmapped_reason`, `evidence_event_ids`, `created_at`,
`updated_at`, plus workflow fields `assignee` (`{id, username}` or null), `acknowledged_at`,
`acknowledged_by`, `resolution` (`{reason, note, resolved_by, resolved_at}` or null) and
`incident` (`{id, reference}` or null).

Bulk operations are not implemented.

### Incidents

An incident groups alerts into one investigation. Reads are `viewer`; every change is
`analyst` or `admin`. An alert can belong to at most one incident ([ADR-0010](adr/0010-day7-alert-and-incident-management.md));
closing an incident never modifies its alerts.

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/incidents` | viewer | Filters: `status`, `severity`, `priority` (repeatable), `assignee` (user id or `unassigned`), `from`/`to` (created), `origin` (`auto` or `manual`), `sort`, `limit`, `cursor` |
| POST | `/incidents/correlate` | admin | Group related alerts into incidents now (ADR-0018). Returns `{alerts_considered, alerts_truncated, incidents_created, alerts_attached, incidents_reopened, conflicts, errors, left_ungrouped}`; audited as `incident.correlate`; `409` if a run is in progress. Works whether or not scheduled grouping is enabled. Writes incident records only |
| POST | `/incidents` | analyst | Body `{title, description?, severity?, priority?, alert_ids[]}` (0-50 alerts, no duplicates). Severity defaults to the highest alert severity, priority (`p1`-`p4`) to a mapping from severity. `409` if any alert already belongs to an incident; `422` if an alert does not exist. All-or-nothing: if any step fails, no incident, link or history entry is left behind |
| GET | `/incidents/{id}` | viewer | Incident with its linked `alerts` (oldest first) and `correlation`: per alert `{method, role, matched, signals[{type, value}], gap_seconds, linked_at}` explaining an automatic link. Incident fields added in Day 16: `origin`, `entities{ips,users}`, `first_alert_at`, `last_alert_at`, `related_reference` |
| PATCH | `/incidents/{id}` | analyst | `title`, `description`, `severity`, `priority` (at least one). Not on closed incidents. `409` if another request changed one of the same fields meanwhile; edits to other fields do not conflict |
| PUT | `/incidents/{id}/assignee` | analyst | Same rules as alerts, including `409` on a concurrent reassignment |
| POST | `/incidents/{id}/status` | analyst | Body `{status, resolution?, note?}` |
| POST | `/incidents/{id}/alerts` | analyst | Body `{alert_ids[]}`: link more alerts. `409` if any is already linked, or if the incident would exceed **500 alerts** (nothing is linked in either case) |
| DELETE | `/incidents/{id}/alerts/{alert_id}` | analyst | Unlink; the alert is untouched. Linking and unlinking are all-or-nothing: if any step fails, the links and their history are restored |
| POST | `/incidents/{id}/notes` | analyst | Body `{text}` |
| GET | `/incidents/{id}/timeline` | viewer | Notes and history, newest first. `limit`, `cursor` |

Incident statuses and transitions: `open → investigating | contained | resolved`;
`investigating → contained | resolved`; `contained → investigating | resolved`;
`resolved → closed | investigating`; `closed → investigating` (**admin only**).

- `resolved` requires `resolution: {type, summary (10-4000 chars), root_cause?}`; `type` is
  `remediated`, `false_alarm`, `benign`, `risk_accepted` or `other`.
- `closed` requires a `note`. A case cannot be closed without being resolved first.
- Moving back out of `resolved` or `closed` requires a `note` (the reason).
- Closed incidents accept no edits, notes, assignment or link changes. If an incident closes
  while a link, unlink or note request is in flight, that request is undone and fails with `409`.
- A well-formed status request from a non-admin on a closed incident always gets `403` (and an
  `authz.denied` audit record), whatever the target or note; an admin then gets the normal
  checks (for example `422` when the reopen reason is missing). A body that fails schema
  validation (for example `resolved` without `resolution`) is rejected with `422` by request
  parsing first, for anyone, and is not audited.
- `alert_count` is always the true number of linked alerts; `alerts` lists at most 500.

Incident fields: `id`, `reference` (`INC-0001`), `title`, `description`, `severity`,
`priority`, `status`, `assignee`, `alert_count`, `created_by`, `created_at`, `updated_at`,
`resolved_at`, `closed_at`, `resolution`, `closure` (`{note, closed_by, closed_at}`).

### Assignable users

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/users/assignable` | analyst | Active analysts and admins as `{id, username, role}` only (no email or login state) |

### Response (simulated)

Day 17, [ADR-0019](adr/0019-simulated-response-playbooks.md). **Every action is a simulation**: each
execution carries `simulated: true`, `real_world_effect: "none"` and a `notice`, and every step result
repeats the first two. Nothing here changes a firewall, account or endpoint or sends a message.

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/response/actions` | viewer | The closed action catalog `{items[{type, label, description, impactful, simulated, params_schema}], notice}` |
| GET | `/response/playbooks` | viewer | `enabled` (bool), `applicable_to` (incident id: only enabled playbooks matching its severity and status). Returns `{items[]}` |
| POST | `/response/playbooks` | admin | Body `{name, description?, enabled?, severities[], incident_statuses?, requires_approval?, steps[]}`. `422` for any invalid definition (duplicate or forward step reference, unknown action, bad parameters, `requires_approval: false` with an impactful step); `409` for a duplicate name |
| GET | `/response/playbooks/{id}` | viewer | One playbook with `version` and `definition_hash` |
| PATCH | `/response/playbooks/{id}` | admin | Body `{expected_version, ...fields}`. `409` if the version moved. Past executions are unaffected |
| GET | `/response/executions` | viewer | `incident_id`, `playbook_id`, `status` (repeatable), `limit`, `cursor`; newest first |
| POST | `/response/incidents/{id}/executions` | analyst | Body `{playbook_id, note?}`. `201` with the execution; `409` if the playbook is disabled or does not apply, the incident is not open/investigating/contained, or an active execution of this playbook already exists for it |
| GET | `/response/executions/{id}` | viewer | Execution with `steps[]`, `summary` and the frozen `playbook_snapshot` |
| POST | `/response/executions/{id}/approve` | admin | Body `{note?}`. `403` (audited) if you requested it, unless self-approval is enabled; `409` if not pending or the incident is no longer open |
| POST | `/response/executions/{id}/reject` | admin | Body `{note}` (required) |
| POST | `/response/executions/{id}/run` | analyst | Runs an `approved` execution and returns the finished record. `409` if it is in any other state, including already running |
| POST | `/response/executions/{id}/cancel` | analyst | The requester or an admin (`403` otherwise). Before running: immediate. While running: sets `cancel_requested` and stops before the next step |

Statuses: `pending_approval`, `approved`, `rejected`, `running`, `completed`, `partially_completed`,
`failed`, `cancelled`. Step statuses: `pending`, `running`, `completed`, `failed`, `skipped`,
`cancelled`; a skipped or cancelled step has a `skipped_reason`. Incident timelines gain
`response_requested`, `response_approved`, `response_rejected`, `response_cancelled` and
`response_finished` entries. The request and response shapes are pinned by
`backend/tests/contract_shapes/response_playbooks.json`.

### Machine learning

Implemented Day 9. ML is advisory: nothing here blocks or changes users, IPs or ingestion. There is
deliberately **no** endpoint to upload, train, activate or delete a model (use the operator CLI,
`python -m app.cli ml-train` / `ml-score`; see [ml-anomaly-detection.md](ml-anomaly-detection.md)).

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/ml/status` | viewer | `{enabled, running, advisory_only, model, last_run, feedback, notice}`. `model` (or `null`) has `version`, `created_at`, `threshold`, `window_seconds`, `training_data_kind` (`synthetic` or `stored_events`), `training_windows` and `evaluation` (the stored report: metrics are `null`/"unavailable" when no labels exist; simulated results carry `notice`). Hashes and file paths are never returned |
| POST | `/ml/run` | admin | Starts a scoring run in the background and returns `202 {"status":"started"}` immediately. `409` if ML is disabled or a run is in progress. Audited as `ml.run`. The outcome appears in `last_run` of `/ml/status` |
| PUT | `/alerts/{id}/ml-feedback` | analyst | Body `{verdict: "true_positive" \| "false_positive" \| "unsure", note?}` (unknown fields `422`). One verdict per analyst per alert; resubmitting replaces it. `409` if the alert was not raised by ML, `404` if unknown. Audited as `alert.ml_feedback` (verdict only, never the note). Does not change the alert or the model |

Alert responses gain `source` (`"rule"` or `"ml"`; absent on old alerts means `rule`). `GET /alerts/{id}`
adds `ml` for ML alerts: `model_version`, `anomaly_score`, `threshold`, `training_data_kind`,
`window_start`/`window_end`, `contributions[]` (`feature`, `label`, `value`, `baseline`, `z`,
`direction`), `explanation` and `explanation_note`. Filter ML alerts with `GET /alerts?rule_key=ml.anomaly`.

### Dashboard

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/dashboard/summary` | viewer | KPI tiles |
| GET | `/dashboard/timeseries` | viewer | `metric`, `interval`, `from`, `to` |
| GET | `/dashboard/top` | viewer | `field` ∈ {source_ip, user, rule, technique}, `limit` |
| GET | `/dashboard/mitre` | viewer | alert counts per tactic/technique (heatmap) |

### Simulator (development only) — planned, not built

Disabled unless `SOC_ENV=development` **and** the user is admin.

| Method | Path |
|---|---|
| GET | `/simulator/scenarios` |
| POST | `/simulator/run` (`scenario`, `seed`, `speed`) |
| POST | `/simulator/stop` |

### Audit

| Method | Path | Auth |
|---|---|---|
| GET | `/audit` | admin only (`403` for everyone else, itself audited as `authz.denied`). **Day 14**, read-only: no other method exists. Filters (all optional, unknown parameters `422`): `actor_id` (24-hex id or `system`), `action`, `outcome` (`success`, `failure`, `denied`), `target_type`, `target_id`, `ip`, `request_id`, `from` (inclusive) and `to` (exclusive, ISO-8601 with timezone), `sort` (`-ts` default, or `ts`), `limit` (1-200, default 50), `cursor`. Matched by equality only: no free text, no patterns. Response `{items, next_cursor}`; each item has exactly `id`, `ts`, `actor_id`, `actor_role`, `action`, `outcome`, `target_type`, `target_id`, `ip`, `request_id`, `details`. `details` is sanitized again on read (sensitive-looking keys removed at every depth, strings and nesting bounded). A query without a `cursor` is recorded as `audit.read` (filters used and the number of rows returned, never the rows); later pages of it are not. See [ADR-0016](adr/0016-operator-visibility.md) |

### Realtime

Realtime is implemented as **Server-Sent Events**, not WebSocket. See `GET /stream` under
"Dashboard and realtime" below and [ADR-0012](adr/0012-realtime-sse-invalidation.md). The earlier
design (`POST /realtime/ticket` and `WS /ws/stream`) was **not built and is not planned**; the stream
carries invalidation hints only, and the browser refetches over REST.

## Dashboard and realtime

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/dashboard/summary` | viewer+ | 24 h KPIs. `previous` is null where no history is stored; `mttr_minutes.available=false` (with `reason`) when no incident was resolved in the window |
| GET | `/dashboard/timeseries?metric=events\|alerts` | viewer+ | 24 zero-filled hourly buckets; alerts stacked by severity |
| GET | `/dashboard/top?field=source_ip\|user&limit=1..20` | viewer+ | by event count; `user` is `metadata.username`; events without it are not counted |
| GET | `/stream` | viewer+ | Server-Sent Events; bearer header only; frames: `ready`, `invalidate {topics}`, `reauth {reason}`, comment keep-alives. Hints only, never data. See [ADR-0012](adr/0012-realtime-sse-invalidation.md) |
