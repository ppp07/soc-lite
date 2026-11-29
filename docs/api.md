# API Design

> Status: **Approved design (Day 1); auth, users, API keys, ingestion and events implemented on Day 5** (deviations in [ADR-0008](adr/0008-day5-backend-core-decisions.md)). Once implemented, the live OpenAPI spec is served at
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
| `analyst` | viewer + update alerts/incidents, approve/revert response actions, run ML scoring |
| `admin` | analyst + manage users, API keys, rules, playbooks, ML training, simulator, audit log |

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
| POST | `/auth/refresh`, `/auth/logout` | refresh cookie | planned | deferred; see [ADR-0008](adr/0008-day5-backend-core-decisions.md) |

There is **no public registration**. The first admin is created with `python -m app.cli create-admin`.
`401` responses carry `WWW-Authenticate: Bearer`. Five consecutive failed logins lock the account
for 15 minutes (the correct password is refused while locked). Passwords: 12-128 characters, not
common, not containing the username.

### Users & API keys

| Method | Path | Auth | Status |
|---|---|---|---|
| GET, POST | `/users` | admin | **Day 5** |
| GET, PATCH | `/users/{id}` | admin | **Day 5** (`PATCH`: `role`, `is_active`, `password`; an admin cannot demote or deactivate themself, and the last active admin is protected) |
| DELETE | `/users/{id}` | admin | planned (deactivate instead) |
| GET, POST | `/api-keys` | admin | **Day 5** (key value returned **once** on create, `Cache-Control: no-store`) |
| DELETE | `/api-keys/{id}` | admin | **Day 5** (revokes; `204`) |

### Ingestion

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/ingest/events` | `X-API-Key` (`ingest:write`) | **Day 5.** Batch of structured JSON events |
| POST | `/ingest/logs` | API key | planned: raw lines (parsing milestone) |
| GET | `/ingest/sources`, `/ingest/stats` | analyst | planned |

Request: `{"events": [ {event}, ... ]}`. Each event (unknown fields rejected):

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
cursor is only valid with the sort order it was issued for. Planned: `user`, free-text `q`.

### Detection rules

**Day 6.** Rule keys: `auth.repeated_failed_login`, `auth.brute_force`,
`auth.success_after_failures`, `auth.multiple_source_ips`, `auth.unusual_source_ip`,
`events.high_volume`, `access.repeated_denied`.

| Method | Path | Auth |
|---|---|---|
| GET | `/rules` | viewer |
| GET | `/rules/{key}` | viewer |
| PATCH | `/rules/{key}` | admin: body `{enabled?, params?}`; `params` is merged into the current values and validated against that rule's bounded model (`422` otherwise; unknown fields rejected). Audited as `rule.enable` / `rule.disable` / `rule.params_update` |
| POST | `/detection/run` | admin: evaluate all enabled rules now and record alerts; returns counts (`alerts_created`, `alerts_updated`, `alerts_unchanged`, `alerts_suppressed`, `rule_errors`, `detection_errors`, `scans_truncated`, `rules_skipped_incomplete_history`, ...); success and failure are both audited as `detection.run`; `409` if a run is already in progress. Takes no action beyond writing alerts |

A rule is returned with `enabled`, `params`, `default_params`, `lookback_seconds`, its `mitre`
mapping (tactic, technique, explanation) or `mitre_unmapped_reason`, and `attack_version`.

Events may carry two optional `metadata` keys that rules use: `username` (account name) and
`status_code` (HTTP status). Without them, account-based rules ignore the event.

### Alerts

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/alerts` | viewer | **Day 6.** Filters: `severity` (repeatable), `min_severity`, `status` (repeatable), `rule_key`, `technique_id`, `ip`, `from`/`to` (alert `created_at`, timezone required, `from < to`), `sort` (`-created_at` default, or `created_at`), `limit` (1-200), `cursor`. Unknown parameters are `422`. Response `{items, next_cursor}` |
| GET | `/alerts/{id}` | viewer | **Day 6.** Adds `rule_params`, `details`, `window_seconds` and `evidence` (the linked events that still exist; no `raw`) |
| PATCH | `/alerts/{id}` | analyst | planned (alerts lifecycle milestone): status, assignee (state machine enforced) |
| POST | `/alerts/{id}/comments` | analyst | planned |
| POST | `/alerts/bulk` | analyst | planned |

Alert fields: `id`, `rule_key`, `rule_name`, `title`, `description`, `severity`,
`severity_reason` (why this level), `status`, `first_seen`, `last_seen`, `count`, `entities`
(`ips`, `users`), `mitre`, `mitre_unmapped_reason`, `evidence_event_ids`, `created_at`, `updated_at`.

### Incidents

| Method | Path | Auth |
|---|---|---|
| GET, POST | `/incidents` | viewer / analyst |
| GET, PATCH | `/incidents/{id}` | viewer / analyst |
| POST | `/incidents/{id}/alerts` | analyst |
| POST | `/incidents/{id}/timeline` | analyst |

### Response (simulated)

| Method | Path | Auth |
|---|---|---|
| GET, POST | `/playbooks` | analyst / admin |
| PATCH, DELETE | `/playbooks/{id}` | admin |
| GET | `/response/actions` | analyst |
| POST | `/response/actions/{id}/approve` | analyst |
| POST | `/response/actions/{id}/reject` | analyst |
| POST | `/response/actions/{id}/revert` | analyst |
| GET | `/blocklist` | analyst |
| DELETE | `/blocklist/{id}` | analyst |

### Machine learning

| Method | Path | Auth |
|---|---|---|
| GET | `/ml/models` | viewer |
| POST | `/ml/train` | admin (async job) |
| POST | `/ml/models/{id}/activate` | admin |
| POST | `/ml/score` | analyst (score a feature vector, for testing) |

### Dashboard

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/dashboard/summary` | viewer | KPI tiles |
| GET | `/dashboard/timeseries` | viewer | `metric`, `interval`, `from`, `to` |
| GET | `/dashboard/top` | viewer | `field` ∈ {source_ip, user, rule, technique}, `limit` |
| GET | `/dashboard/mitre` | viewer | alert counts per tactic/technique (heatmap) |

### Simulator (development only)

Disabled unless `SOC_ENV=development` **and** the user is admin.

| Method | Path |
|---|---|
| GET | `/simulator/scenarios` |
| POST | `/simulator/run` (`scenario`, `seed`, `speed`) |
| POST | `/simulator/stop` |

### Audit

| Method | Path | Auth |
|---|---|---|
| GET | `/audit` | admin (filters: actor, action, outcome, time) |

### Realtime

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/realtime/ticket` | viewer | short-lived, single-use WebSocket ticket |

## Realtime: `WS /ws/stream`

1. Client obtains a short-lived (60 s), single-use WebSocket ticket from
   `POST /api/v1/realtime/ticket` (authenticated).
2. Client connects to `/ws/stream?ticket=…&topics=alerts,events,incidents,response`.
3. Server messages:

```json
{"topic": "alerts", "type": "alert.created", "ts": "…", "data": { "id": "…", "severity": "high", "…": "…" }}
```

Tickets are used instead of putting the JWT in the URL, so the token doesn't end up in proxy or server access logs.
