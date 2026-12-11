# Database Schema (MongoDB)

> Status: **design plus implementation notes through build-log Day 11.** Collections are created incrementally; indexes are
> bootstrapped idempotently at startup by `backend/app/db/indexes.py`. Implemented on Day 5:
> `users`, `api_keys`, `events`, `audit_logs`; Day 6: `alerts`, `detection_rules`; Day 7: `incidents`, `incident_alerts`, `activity`, `counters`; Day 8: `refresh_tokens`, `sources`; Day 9: `ml_models`, `ml_feedback`. **Where the implementation differs from the
> tables below, see the "Implemented on Day 5" section and [ADR-0008](adr/0008-day5-backend-core-decisions.md).**

## Conventions

- All timestamps are stored as BSON `Date` in **UTC**.
- `_id` is an `ObjectId`; the API serializes it as a string `id`.
- Secrets are never stored in plaintext: passwords use Argon2id, refresh tokens and API
  keys are stored as SHA-256 hashes.
- Collections holding high-volume data use TTL indexes to bound storage.

## Entity relationships

```mermaid
erDiagram
    USERS ||--o{ REFRESH_TOKENS : has
    USERS ||--o{ API_KEYS : creates
    USERS ||--o{ AUDIT_LOGS : performs
    RAW_LOGS ||--o| EVENTS : "parsed into"
    DETECTION_RULES ||--o{ ALERTS : produces
    EVENTS }o--o{ ALERTS : "evidence for"
    ALERTS }o--o| INCIDENTS : "grouped into"
    PLAYBOOKS ||--o{ RESPONSE_ACTIONS : triggers
    ALERTS ||--o{ RESPONSE_ACTIONS : "responded by"
    RESPONSE_ACTIONS ||--o| BLOCKLIST : creates
    ML_MODELS ||--o{ ALERTS : "scores (ml)"
```

## Implemented on Day 5

- **`users`**: as designed (Argon2id `password_hash`, `role`, `is_active`, `failed_login_count`,
  `locked_until`, timestamps) plus `tokens_valid_from` (tokens issued up to that second are
  rejected; set on password change, deactivation and reactivation). `email` and `username` are stored lower-cased; unique indexes
  `email_unique`, `username_unique`.
- **`api_keys`**: as designed, plus `revoked_at` is not stored (only `revoked`). Scopes: `ingest:write`.
  Unique index `prefix_unique`. Only the SHA-256 of the key is stored.
- **`audit_logs`**: `ts`, `actor_id` (or `"system"`), `actor_role`, `action`, `outcome`,
  `target_type`, `target_id`, `ip`, `request_id`, sanitized `details`. Indexes `ts`, `actor_ts`,
  `action_ts`. The repository exposes insert only. Implemented actions: `auth.login.success|failure`,
  `auth.lockout`, `authz.denied`, `user.create|update|role_change|deactivate|password_change`,
  `apikey.create|revoke|auth.failure`, `system.bootstrap_admin`, `system.admin_password_recovery`.
- **`events`** (flat model; the nested `source{}`/`user{}`/`host{}`/`http{}` objects and 0-10
  severity below are **not** used yet):

| Field | Type | Notes |
|---|---|---|
| `timestamp` | date | event time, UTC |
| `ingested_at` | date | server-set; TTL (`SOC_EVENT_RETENTION_DAYS`, default 30, `0` disables) |
| `category` | enum | `authentication` \| `network` \| `web` \| `process` \| `file` \| `system` \| `other` |
| `action` | string | validated, flexible (`ssh_login`, ...) |
| `outcome` | enum | `success` \| `failure` \| `unknown` |
| `severity` / `severity_rank` | enum / int | `info`..`critical` / 0..4 (range queries and sort) |
| `description` | string | ≤ 1000, control characters neutralized |
| `source_ip`, `destination_ip` | string | normalized IPv4/IPv6; destination optional |
| `source_app` | string | reporting application |
| `metadata` | object | bounded; no `$`-prefixed or dotted keys |
| `raw` | string? | ≤ 8192, detail view only |
| `source_key_id` | ObjectId | API key that submitted it (server-set) |
| `fingerprint` | string? | optional idempotency key |

  Indexes: `ts_id` (`timestamp` ↓, `_id` ↓), `sev_ts`, `cat_ts`, `srcip_ts`, `app_ts`; Day 14 (operator filters,
  measured in [day14-operator-visibility.md](day14-operator-visibility.md)): `web_status_ts_id`
  (`metadata.status_code`, `timestamp` ↓, `_id` ↓) and `web_path_ts_id` (`metadata.path`, ...), both
  partial on `category: "web"`, and `username_ts_id` (`metadata.username`, ...) partial on the field
  existing; unique
  partial `dedupe` (`source_key_id`, `fingerprint`), TTL `ttl_ingested_at` (created, retuned with `collMod` or dropped at startup to match `SOC_EVENT_RETENTION_DAYS`). The events API never
  returns `_id`, `severity_rank`, `source_key_id` or `fingerprint`.
- Implemented on Day 6 (differs from the design tables below; see
  [ADR-0009](adr/0009-day6-detection-engine.md)):
  - `detection_rules` stores **overrides only**: `key` (unique), `enabled`, `params` (validated
    per rule), `updated_by`, `updated_at`. No document = defaults (enabled). `mitre` is not stored
    (it lives in code, `detection/mitre.py`).
  - `alerts`: `rule_key`, `rule_name`, `title`, `description`, `severity`, `severity_rank`,
    `severity_reason`, `status` (`new` \| `acknowledged` \| `in_progress` \| `resolved` \|
    `false_positive`), `fingerprint` (unique), `entity_key`, `entities{ips[], users[]}`,
    `first_seen`, `last_seen`, `count`, `window_seconds`, `mitre[]` (snapshot, with
    explanation), `mitre_unmapped_reason`, `evidence_event_ids` (ObjectIds, max 100), `rule_params`
    (thresholds in force), `details`, `created_at`, `updated_at`. Day 11 adds an integer `version`
    (optional: a missing value is 0; incremented atomically by every write, and used as the
    compare-and-set token when merging; never returned by the API; see
    [day11-reliability.md](day11-reliability.md)). Day 7 adds the workflow
    fields (all optional, so Day 6 documents stay valid): `assignee_id` (string user id) and
    `assignee_username`, `acknowledged_at`, `acknowledged_by`, and `resolution`
    (`{reason, note, resolved_by, resolved_at}`; cleared on reopen). The incident link is **not**
    stored on the alert (see `incident_alerts`) and comments live in `activity`, so the
    design table's `incident_id` and `comments` fields do not exist. ML alerts use `source=ml` and an `ml` subdocument (Day 9) instead of a design-table `ml_score` field.
  - Alert indexes: unique `fingerprint_unique`; `created_id`; `status_sev_created`;
    `rule_entity_seen` (dedup merge lookup); `technique`; `ip_created`;
    `assignee_status_created` (Day 7). The API never returns
    `_id`, `fingerprint`, `severity_rank`, `entity_key`.
- Implemented on Day 7 (differs from the design tables below; see
  [ADR-0010](adr/0010-day7-alert-and-incident-management.md)):
  - `incidents`: `reference` (unique, `INC-0001`), `title`, `description`, `severity` +
    `severity_rank`, `priority` (`p1`-`p4`), `status`, `assignee_id`, `assignee_username`,
    `created_by`, `created_by_id`, `created_at`, `updated_at`, `resolved_at`, `closed_at`,
    `resolution` (`{type, summary, root_cause, resolved_by, resolved_at}`), `closure`
    (`{note, closed_by, closed_at}`). There is no embedded `alert_ids` or `timeline`.
    Indexes: `reference_unique`, `created_id`, `status_sev_created`, `assignee_status_created`.
  - `incident_alerts`: one document per link: `incident_id`, `incident_reference`, `alert_id`,
    `linked_by`, `linked_at`. Unique index `alert_unique` on `alert_id` (an alert belongs to at
    most one incident, and the pair can never be duplicated); index `incident`.
  - `activity`: append-only notes and history for alerts and incidents: `target_type`
    (`alert` | `incident`), `target_id`, `kind`, `actor_id`, `actor_username`, `actor_role`,
    `text` (notes, reasons), `data` (small structured detail), `ts`. Index `target_ts`.
    The repository exposes insert and read only.
  - `counters`: `{_id: "incident", seq}` for atomic reference numbers.
  - Day 16 ([ADR-0018](adr/0018-incident-auto-grouping.md)), all optional, no migration: `incidents`
    gain `origin` (`auto`; absent = manual), `entities{ips,users}`, `first_alert_at`, `last_alert_at`,
    `auto_severity`, `related_reference`; index `origin_last_alert`. `incident_alerts` gain `method`
    (`auto`|`manual`) and `correlation{role, matched, signals, gap_seconds}`. New collection
    `correlation_exclusions` (`alert_id` unique, `incident_reference`, `excluded_by`, `excluded_at`):
    alerts an analyst removed from an automatic incident. Alerts gain index `status_last_seen`.
  - Day 17 ([ADR-0019](adr/0019-simulated-response-playbooks.md)), two new collections, no change to existing ones:
    - `playbooks`: `name`, `name_key` (case-folded, unique), `description`, `enabled`, `severities[]`,
      `incident_statuses[]`, `requires_approval`, `steps[{id, action, params, depends_on, condition}]`,
      `version`, `definition_hash`, `created_by`/`updated_by` (user ids), `created_at`, `updated_at`.
      Indexes `name_unique`, `enabled_name`. No delete.
    - `playbook_executions`: `reference` (`RSP-000001`, unique), `incident_id`, `incident_reference`,
      `playbook_id`, `playbook_name`, `playbook_version`, `definition_hash`, `snapshot` (the frozen
      definition), `status`, `active` (true until final), `requested_by{id,username}`, `requested_at`,
      `note`, `approval{required, decision, decided_by, decided_at, note}`, `started_at`, `finished_at`,
      `cancel_requested`, `cancelled_by`, `steps[{id, action, label, status, depends_on, condition,
      started_at, finished_at, skipped_reason, error, result}]`, and run bookkeeping (`run_token`,
      `run_by`, `heartbeat_at`, `recovered`). Indexes: `reference_unique`;
      `one_active_per_incident_playbook` (**unique** on `(incident_id, playbook_id)`, partial on
      `active: true`); `incident_requested`, `requested_id`, `status_requested`, `playbook`.
      Every `result` carries `simulated: true` and `real_world_effect: "none"`.
    - `counters` gains `{_id: "execution", seq}`; `activity` kinds gain `response_*` values.
- Not created: `raw_logs` (no raw-line store is planned), `response_actions` and `blocklist` (superseded by `playbook_executions`; nothing real is blocked, so there is nothing to list). `refresh_tokens` and `sources` arrived on Day 8, `ml_models` and `ml_feedback` on Day 9.

## Collections

### `users`

| Field | Type | Notes |
|---|---|---|
| `email` | string | unique |
| `username` | string | unique |
| `password_hash` | string | Argon2id |
| `role` | enum | `admin` \| `analyst` \| `viewer` |
| `is_active` | bool | |
| `failed_login_count` | int | for lockout |
| `locked_until` | date? | |
| `created_at`, `last_login_at` | date | |

Indexes: unique `email`, unique `username`.

### `refresh_tokens`

| Field | Type | Notes |
|---|---|---|
| `user_id` | ObjectId | |
| `token_hash` | string | SHA-256 of opaque token |
| `family_id` | string | rotation family; reuse revokes family |
| `expires_at` | date | TTL |
| `revoked_at` | date? | |
| `created_ip`, `user_agent` | string | |

Indexes: unique `token_hash`; `family_id`; TTL on `expires_at`.

### `api_keys`

| Field | Type | Notes |
|---|---|---|
| `name` | string | |
| `key_prefix` | string | first 8 chars, for lookup/display |
| `key_hash` | string | SHA-256 of full key |
| `scopes` | string[] | e.g. `ingest:write` |
| `created_by` | ObjectId | |
| `last_used_at` | date? | |
| `revoked` | bool | |

Indexes: unique `key_prefix`.

### `raw_logs`

| Field | Type | Notes |
|---|---|---|
| `received_at` | date | TTL (default 7 days) |
| `source_type` | enum | `http` \| `file` \| `syslog` \| `simulator` |
| `source_name` | string | |
| `raw` | string | bounded length |
| `parse_status` | enum | `pending` \| `parsed` \| `failed` |
| `parse_error` | string? | |
| `event_id` | ObjectId? | |

Indexes: TTL `received_at`; `parse_status`.

### `events` (normalized)

| Field | Type | Notes |
|---|---|---|
| `timestamp` | date | event time (from log) |
| `ingested_at` | date | |
| `category` | enum | `authentication` \| `network` \| `web` \| `process` \| `file` |
| `action` | string | e.g. `ssh_login`, `http_request`, `connection_denied` |
| `outcome` | enum | `success` \| `failure` \| `unknown` |
| `severity` | int | 0–10 |
| `source` | object | `ip`, `port`, `geo{country, city, lat, lon}` |
| `destination` | object | `ip`, `port` |
| `user` | object | `name`, `id?` |
| `host` | object | `name` |
| `http` | object? | `method`, `path`, `status`, `bytes` |
| `scenario_id` | string? | simulator scenario tag, for demos/tests |
| `raw_log_id` | ObjectId | |
| `tags` | string[] | |

Indexes: `timestamp` desc; `{source.ip, timestamp}`; `{user.name, timestamp}`;
`{category, outcome, timestamp}`; optional TTL (default 30 days).

### `detection_rules`

| Field | Type | Notes |
|---|---|---|
| `key` | string | unique, stable identifier (e.g. `brute_force.classic`) |
| `name`, `description` | string | |
| `type` | enum | `rule` \| `ml` |
| `enabled` | bool | |
| `severity` | enum | `low` \| `medium` \| `high` \| `critical` |
| `params` | object | rule-specific (threshold, window_s, …), validated per rule |
| `mitre` | object[] | `{tactic_id, tactic, technique_id, technique, subtechnique_id?}` |
| `updated_by`, `updated_at` | | |

Indexes: unique `key`.

### `alerts`

| Field | Type | Notes |
|---|---|---|
| `rule_key` | string | |
| `title` | string | |
| `severity` | enum | |
| `status` | enum | `new` \| `acknowledged` \| `in_progress` \| `resolved` \| `false_positive` |
| `fingerprint` | string | hash of rule + key entities, for dedupe |
| `first_seen`, `last_seen` | date | |
| `count` | int | deduplicated occurrences |
| `entities` | object | `ips[]`, `users[]`, `hosts[]` |
| `mitre` | object[] | copied from rule at creation time |
| `evidence_event_ids` | ObjectId[] | capped |
| `source` | enum? | `rule` (absent on old alerts) \| `ml` (Day 9) |
| `ml` | object? | ML alerts only: `model_version`, `anomaly_score`, `threshold`, `training_data_kind`, `window_start`/`window_end`, `contributions[]`, `explanation`, `explanation_note` |
| `assignee_id` | ObjectId? | |
| `incident_id` | ObjectId? | |
| `comments` | object[] | `{author_id, ts, body}` |
| `created_at`, `updated_at` | date | |

Indexes: `{status, severity, created_at}`; `fingerprint`; `incident_id`;
`mitre.technique_id`.

### `ml_models` (Day 9)

Trusted manifests for model artifacts (the files are in `SOC_ML_MODEL_DIR`). Fields: `version`
(unique, `if-<UTC stamp>-<8 hex of sha>`), `artifact` (file name, strict pattern), `sha256`,
`size_bytes`, `status` (`active` \| `retired`), `created_at`, `feature_schema_version`,
`feature_names`, `threshold`, `baseline_median`/`baseline_scale`, `window_seconds`, `params`,
`training` (`data_kind` = `synthetic` \| `stored_events`, window counts, period; no event
content), `metrics` (evaluation report; unlabelled data has `null` precision/recall),
`library_versions`. Indexes: unique `version`; unique partial `status` where `active` (at most
one active model).

### `ml_feedback` (Day 9)

One verdict per analyst per ML alert: `alert_id` (string), `user_id`, `username`, `verdict`
(`true_positive` \| `false_positive` \| `unsure`), `note?`, `model_version?`, `created_at`,
`updated_at`. Indexes: unique `{alert_id, user_id}`; `created_at`. Never used for training.

### `incidents`

| Field | Type | Notes |
|---|---|---|
| `number` | string | unique, `INC-0001` |
| `title` | string | |
| `severity`, `priority` | enum | |
| `status` | enum | `open` \| `investigating` \| `contained` \| `resolved` \| `closed` |
| `owner_id` | ObjectId? | |
| `alert_ids` | ObjectId[] | |
| `entities` | object | union of alert entities |
| `mitre` | object[] | union of alert techniques |
| `timeline` | object[] | `{ts, actor_id, type, message}` |
| `opened_at`, `acknowledged_at`, `resolved_at` | date | MTTA/MTTR |

Indexes: unique `number`; `{status, opened_at}`.

### `playbooks`

| Field | Type | Notes |
|---|---|---|
| `name` | string | |
| `enabled` | bool | |
| `mode` | enum | `auto` \| `approval` |
| `dry_run` | bool | |
| `trigger` | object | `rule_keys[]`, `min_severity`, `mitre_technique_ids[]?` |
| `actions` | object[] | `{type, params}`; `type` ∈ simulated action catalog |

### `response_actions`

| Field | Type | Notes |
|---|---|---|
| `playbook_id`, `alert_id`, `incident_id` | ObjectId? | |
| `type` | enum | `block_ip` \| `disable_user` \| `notify` \| `escalate` \| `open_incident` |
| `params` | object | |
| `status` | enum | `pending_approval` \| `executed` \| `failed` \| `reverted` \| `rejected` |
| `dry_run` | bool | |
| `simulated` | bool | **always `true`**; enforced in code and tests |
| `executed_by` | ObjectId \| `"system"` | |
| `executed_at`, `reverted_at` | date? | |
| `result` | object | |

Indexes: `{status, executed_at}`; `alert_id`; `incident_id`.

### `blocklist` (simulated)

| Field | Type | Notes |
|---|---|---|
| `type` | enum | `ip` \| `user` |
| `value` | string | |
| `reason` | string | |
| `source_action_id` | ObjectId | |
| `expires_at` | date? | TTL |
| `created_at` | date | |

Indexes: unique `{type, value}`; TTL `expires_at`.

### `ml_models`

| Field | Type | Notes |
|---|---|---|
| `name`, `version` | string, int | |
| `algorithm` | string | `isolation_forest` |
| `features` | string[] | |
| `params` | object | hyperparameters |
| `metrics` | object | e.g. precision/recall on labelled simulated data |
| `trained_at` | date | |
| `artifact_path` | string | relative to fixed model dir |
| `sha256` | string | verified before load |
| `is_active` | bool | |

Indexes: unique `{name, version}`.

### `audit_logs` (append-only)

| Field | Type | Notes |
|---|---|---|
| `ts` | date | |
| `actor_id` | ObjectId \| `"system"` | |
| `actor_role` | string | |
| `action` | string | from the audit catalog in [security.md](security.md#11-audit-logging) |
| `outcome` | enum | `success` \| `failure` \| `denied` |
| `target_type`, `target_id` | string | |
| `ip`, `user_agent`, `request_id` | string | |
| `details` | object | sanitized; never contains secrets |

Indexes: `ts` desc; `{actor_id, ts}`; `{action, ts}`; Day 14 (keyset pagination over `(ts, _id)` and
the lookups that would otherwise scan the whole collection): `ts_id`, `actor_ts_id`, `action_ts_id`,
`target_ts_id` (`target_id`, `ts`, `_id`), `ip_ts_id`, `request_id`. The first three older indexes are
now redundant with the `_id` versions and can be dropped in a later cleanup. The application exposes
no update or delete operations for this collection; the only read path is `GET /audit` (admin). Every query started without a cursor adds one `audit.read` record (filters and row count only), so the collection grows with use and still has no retention or TTL (an owner decision, see ADR-0016).


## Added on Day 8

- **`refresh_tokens`** (see [ADR-0011](adr/0011-refresh-token-implementation.md)): `token_hash` (unique), `family_id`, `user_id`, `family_started_at`, `idle_expires_at`, `absolute_expires_at`, `used_at`, `revoked_at`/`revoked_reason`, `purge_at` (TTL).
- **`sources`**: `name` (unique), `kind`, `description`, `status` (`active|disabled`), `allowed_apps`, `created_by`, `created_at`, `updated_at`, `last_seen_at`, `last_error_at`, `last_error` (code only), `stats` {`batches`, `accepted`, `duplicates`, `rejected`, `failed`, `rate_limited`}. Indexes: `name_unique`, `status_seen`.
- **`api_keys`**: new optional `source_id` (binds the key to a source) and `expires_at` (set when a key is rotated out); index `source_created`.
- **`events`**: new internal `source_id` (never returned by the events API).
