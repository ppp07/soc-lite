# APORIA e-commerce integration (SOC-Lite side)

This guide describes, from SOC-Lite's point of view, how the APORIA storefront reports security events to SOC-Lite:
what SOC-Lite is configured with, what it accepts, what it does with each event and what it cannot see. It is written
from the code of **both** implementations (dated 2026-12-11). Where something is a convention rather than something
SOC-Lite enforces, it says so.

Related documents: [ecommerce-integration-contract.md](ecommerce-integration-contract.md) (the wire contract, the
authority for compatibility), [ecommerce-detection-coverage.md](ecommerce-detection-coverage.md) (rules and thresholds),
[ecommerce-e2e-validation.md](ecommerce-e2e-validation.md) (end-to-end evidence), [integrations.md](integrations.md)
(source registry), [api-reference.md](api-reference.md), [configuration.md](configuration.md),
[detection-rules.md](detection-rules.md), [alerts-and-incidents.md](alerts-and-incidents.md),
[security.md](security.md). On the APORIA side (repository `ecommerce-platform`): `docs/SOC-LITE-INTEGRATION.md`,
`docs/SOC-LITE-LOCAL.md`, `docs/FINAL-DEMO-SCRIPT.md`.

## 1. APORIA as an external event source

SOC-Lite has two ways to receive events, both through the same endpoint, `POST /api/v1/ingest/events`:

| | Collectors ([collectors.md](collectors.md)) | An application such as APORIA |
|---|---|---|
| Who produces the event | A separate SOC-Lite process (`collector/`) that reads log files (Linux authentication logs, Nginx logs) and converts lines into events | The application itself, from server-side code, already structured |
| Source kind | Registered like any source | Registered as kind `generic_http` (the default; `kind` is a descriptive label only and enables no behaviour) |
| Delivery and retry | Collector's checkpoints and sender | The application's own outbox (APORIA: a PostgreSQL table) |
| What SOC-Lite ships | The collector | **Nothing**: there is no SOC-Lite SDK or agent for APORIA, and SOC-Lite contains no APORIA code |

SOC-Lite never connects to APORIA and APORIA never connects to SOC-Lite's MongoDB. APORIA only calls the HTTP API with
an `X-API-Key`. A new application needs a registered source and a key, nothing else.

## 2. Configuring the event source

An administrator does this once per APORIA environment. APORIA never creates keys. There is **no CLI command for
sources or keys** (`python -m app.cli` only has `create-admin`, `reset-admin-password`, `detect`, `correlate`, ML and
playbook commands); use the Sources page of the UI or the API.

1. Log in as an admin (`POST /api/v1/auth/login` with `{"username", "password"}`; use the returned bearer token).
2. Register the source (admin only):

```http
POST /api/v1/sources
{"name": "aporia-prod", "kind": "generic_http",
 "allowed_apps": ["aporia-web", "aporia-admin"]}
```

   `name` matches `^[a-z0-9][a-z0-9._-]{1,62}$`. Convention: one source and one key per APORIA environment
   (`aporia-prod`, `aporia-staging`, `aporia-dev`; the validated lab used `aporia-test`), so a leaked development key
   cannot write production events. `allowed_apps` is optional in SOC-Lite but **should be set**: see section 4.

3. Issue a key bound to the source (admin only):

```http
POST /api/v1/sources/{source_id}/keys
{"name": "aporia-prod-key"}
```

   The response carries `api_key` **once** (`Cache-Control: no-store`); SOC-Lite stores only its SHA-256 hash. The key's
   only scope is `ingest:write`. `name` is 1 to 80 characters of `A-Za-z0-9 ._-`. (`POST /api/v1/api-keys` also exists but
   creates a key **not bound to any source**, with no `allowed_apps` enforcement and no per-source metrics: do not use it
   for APORIA.) Revoke with `DELETE /api/v1/api-keys/{key_id}`; rotate with
   `POST /api/v1/sources/{source_id}/keys/{key_id}/rotate` (`grace_hours` 0 to 168, default 24).

4. Put the key only in APORIA's **server** environment. Variable names, verified in APORIA's source
   (`src/lib/soc/config.ts`, `outbox.ts`, `security-events/*`, `app/api/internal/soc/drain/route.ts`):

| Variable (APORIA server environment) | Required | Meaning |
|---|---|---|
| `SOC_LITE_URL` | yes | Base URL of SOC-Lite. Path prefix kept; APORIA appends `api/v1/ingest/events`. `http://` is refused in production unless the host is loopback |
| `SOC_LITE_API_KEY` | yes | The key from step 3 (at least 16 characters, no whitespace). Never a `NEXT_PUBLIC_*` variable |
| `SOC_LITE_ENV` | no | Environment label (`prod`, `staging`, `dev`, `test`); falls back to `VERCEL_ENV`, then `NODE_ENV`. Becomes `metadata.environment` and part of every fingerprint |
| `SOC_LITE_ENABLED` | no | `0`, `false`, `off` or `no` switch reporting off and keep the settings |
| `SOC_LITE_TIMEOUT_MS` | no | Per-request timeout, 1000 to 15000, default 5000 |
| `SOC_OUTBOX_MAX_PENDING` | no | Outbox cap per environment, 10 to 50000, default 5000 |
| `SOC_PSEUDONYM_SECRET` | no | Key of the account handles; defaults to `BETTER_AUTH_SECRET`. Changing it changes every handle |
| `CRON_SECRET` | no | At least 16 characters; enables the drain route (section 7) |

With neither `SOC_LITE_URL` nor `SOC_LITE_API_KEY` set, the integration is off and APORIA generates nothing. If only one
is set, or the URL is unusable, it is reported as `misconfigured` with named problems (see section 11).

SOC-Lite-side limits an operator may tune: `SOC_INGEST_RATE_LIMIT_PER_MINUTE` (default 600 events per key per minute),
`SOC_INGEST_MAX_BATCH_SIZE` (500), `SOC_INGEST_MAX_BODY_BYTES` (1 MiB) and `SOC_EVENT_RETENTION_DAYS` (30); see
[configuration.md](configuration.md).

## 3. Authentication

| Item | Behaviour |
|---|---|
| Header | `X-API-Key: <key>`. APORIA sends it with `content-type: application/json` and `user-agent: aporia-soc-reporter/1`, only from server code, and never follows redirects (`redirect: "error"`) so the key cannot be forwarded to another host |
| Valid key | Scope `ingest:write`, not revoked, not expired, bound to a source whose status is `active` |
| Anything else | `401` with the same message for a missing, wrong, revoked or expired key, a key without scope and a disabled source (the reason is audited, not disclosed) |
| Brute-force guard | Bad keys count against the caller's IP: after 20 failures in a minute that IP gets `429`. Valid keys are not throttled by other clients' failures |
| Never in documents | Keys, cron secrets and handles' secrets are never shown in docs, logs, events or APORIA's health output. Examples here use `<key>` placeholders |

APORIA reacts to `401` (and any other credential or URL problem) by **holding** the queue for 15 minutes instead of
retrying, precisely so it does not lock itself out (section 7).

## 4. Allowed applications

APORIA labels each event with `source_app`:

| `source_app` | Used for |
|---|---|
| `aporia-web` | Storefront, accounts, authentication API, checkout, cart |
| `aporia-admin` | Admin console and its actions, and `integration_check` |

`source_app` is **self-declared** in the payload. Enforcement is by the source's `allowed_apps`
(`modules/ingestion/service.py`): after an event passes schema validation, if the source has a non-empty `allowed_apps`
and the event's lower-cased `source_app` is not in it, that single event is rejected with location `["source_app"]` and
message `source_app is not permitted for this source`. With `allowed_apps = [aporia-web, aporia-admin]`, a stolen APORIA
key cannot post events as another service, and a different service's key cannot post as APORIA. If `allowed_apps` is
empty, every valid `source_app` is accepted. The registered source, by contrast, cannot be changed by payload: it is
stamped on every stored event from the key binding.

`allowed_apps` can be edited later with `PATCH /api/v1/sources/{id}` (`allowed_apps`, `status`, `description`).

## 5. The accepted event structure

Body: `{"events": [ ... ]}` with 1 to 500 events and at most 1 MiB. Unknown top-level keys in the body and unknown keys in
an event are rejected (`extra="forbid"`; `modules/ingestion/schemas.py`, `modules/events/schemas.py`).

| Field | Required | Type and rule (SOC-Lite) | What APORIA sends |
|---|---|---|---|
| `timestamp` | yes | ISO-8601 with timezone; naive rejected; stored UTC; rejected if more than 5 minutes in the future or before year 2000 | `new Date().toISOString()` at the time of the event (UTC, `Z`); not the send time |
| `category` | yes | `authentication`, `network`, `web`, `process`, `file`, `system`, `other` | `authentication`, `web`, `system`, `other` |
| `action` | yes | `^[a-z0-9][a-z0-9._-]{0,63}$`, trimmed and lower-cased | Fixed per event kind (section 9) |
| `outcome` | no (default `unknown`) | `success`, `failure`, `unknown` | Always set, fixed per kind |
| `severity` | yes | `info`, `low`, `medium`, `high`, `critical` | Fixed per kind; a few kinds may be raised (section 9) |
| `description` | yes | 1 to 1000 characters; control characters become spaces | A **fixed sentence per kind**; never user input |
| `source_ip` | yes | IPv4 or IPv6 literal (max 45 characters), normalized | First valid entry of `x-forwarded-for`, else `x-real-ip`; see below |
| `source_app` | yes | Same pattern as `action`, lower-cased | `aporia-web` or `aporia-admin` |
| `destination_ip` | no | IP literal | **Never sent** |
| `metadata` | no | Object; at most 3 levels deep and 50 entries in total (list items count); strings up to 1024 characters; integers 64-bit; finite numbers; keys 1 to 64 characters, not starting with `$`, no `.`, no control characters | Flat object, see below |
| `raw` | no | Up to 8192 characters, shown in the event detail | **Never sent** |
| `fingerprint` | no in SOC-Lite, **required by the contract** | `^[A-Za-z0-9._:-]{1,128}$` | `<source_app>:<environment>:<uuid v4>` on every event |

`source_ip` is mandatory in SOC-Lite and keys all IP-based rules, so APORIA does not send an event it cannot attribute: an
event with no valid client IP is dropped and counted (`droppedNoIp`) in production. Outside production with no proxy it
uses `127.0.0.1` and sets `metadata.origin` to `internal`. The forwarding header is trusted as APORIA's platform sets it
(correct on Vercel; behind another proxy a trusted proxy must overwrite it, otherwise a client can choose the IP that
detection is keyed on).

`metadata` keys APORIA sends (a flat object of strings, numbers, booleans and short string lists; a per-kind allow-list
drops every other key):

| Key | Read by SOC-Lite rules? | Content |
|---|---|---|
| `username` | **yes**, the only account key | `acct-<16 hex>` pseudonym (section 6); omitted when there is no account |
| `status_code` | yes | HTTP status (100 to 599) when known (for example 429 on `auth_rate_limited`) |
| `method`, `path`, `user_agent` | yes (web rules only read `http_request` events; they do not match APORIA's actions) | Method; a **route template** such as `/admin/products/{id}` (no query string); user agent cut to 200 characters |
| `reason` | yes (only for `ecommerce.checkout_flagged`, see 9) | Machine code `[a-z0-9_]`, at most 40 characters |
| `environment` | no | `prod`, `staging`, `dev`, `test` |
| `request_id`, `session_ref`, `origin` | no | Platform request id; keyed hash of the session **row** id (never the cookie), only on successful logins; `internal` outside production |
| Event-specific keys | no | Order reference, counts, quantities, signals, role names (section 9) |

Every string APORIA sends is cut to 200 characters and passed through a redactor (section 12). APORIA also checks each
event against a schema that mirrors SOC-Lite's own rules **before** queueing, so SOC-Lite rejections should not occur in
normal operation. APORIA's check is stricter than SOC-Lite's in places (the timestamp must end in `Z`; metadata is flat
and contains no nested objects).

## 6. Pseudonymous account handles

SOC-Lite groups account-level rules by `metadata.username`. APORIA never sends an email address there. It sends
`acct-<16 hex>`:

- Computed by APORIA as `HMAC-SHA256(key, "account" + NUL + lower-cased trimmed login email)`, first 16 hex characters,
  prefixed `acct-`. The key is `SOC_PSEUDONYM_SECRET`, else `BETTER_AUTH_SECRET`, else a fixed development value (a
  deployment always has an auth secret).
- It is derived from the email and **identical** for failed and successful sign-ins and for existing and unknown
  accounts, so SOC-Lite's failures-then-success rules correlate per account without receiving or looking up anything.
  Because it is derived from the email, an account that changes its email address gets a new handle.
- SOC-Lite stores, searches (`GET /api/v1/events?username=...`) and alerts on the handle as is. SOC-Lite cannot reverse it
  and has no secret to do so.

**Mapping a handle back to an account** is done on the APORIA side, by someone who has the deployment's secret and a
candidate email:

```bash
# in the APORIA repository, with the same secret as the deployment that produced the events
SOC_PSEUDONYM_SECRET=<deployment value> pnpm soc:handle someone@example.com
# prints acct-xxxxxxxxxxxxxxxx; search for that value in SOC-Lite
```

Without the same secret it prints the development handle and warns. It is a one-way function: you can confirm a suspected
account, not enumerate accounts from handles. This is why SOC-Lite never sees emails: the minimization is done at the
source, and SOC-Lite itself does not detect or redact personal data (contract section 9).

Events with no account (for example `auth_rate_limited`, a refused admin action with no valid session, password-reset
completion or failure) carry no `username`; account rules then fall back to `source_ip`.

## 7. Idempotency, delivery and retries

### Event identity and de-duplication

SOC-Lite assigns its own event id. The sender's handle is `fingerprint`: SOC-Lite keeps **one event per (API key,
fingerprint)** (a unique partial index) and the **first copy wins**. A second submission is returned as `duplicates` and
counted as accepted. APORIA creates the fingerprint once when the event is built, uses it as the outbox row id, and never
recomputes it on a retry. Idempotency is per key, so after a key rotation the old namespace does not apply: finish
draining APORIA's outbox before retiring the old key.

### The APORIA outbox

Events are stored in the PostgreSQL table `security_event_outbox` (model `SecurityEventOutbox`) as final, redacted wire
payloads. Status (`OutboxStatus`):

| Status | Meaning |
|---|---|
| `PENDING` | Waiting for delivery (or for a later retry) |
| `SENT` | SOC-Lite answered `2xx` **and** its counts and error list accounted for this event |
| `DEAD` | Given up: rejected by SOC-Lite, invalid, too large, expired, or dropped by overflow. Never retried |

Pruning, run opportunistically by the flusher at most every 5 minutes: `SENT` rows are deleted after 24 hours and `DEAD`
rows after 7 days. The outbox keeps only what is needed for delivery and for APORIA's own local counting (client IP and
account handle).

### When APORIA sends

- Reporting is **fail-open**: it never throws, never waits for SOC-Lite or for the database in the customer's request. The
  event is built synchronously and queued and sent afterwards (`after()`).
- Flood control before queueing: at most 30 events per (action, client IP) per minute and 600 per process per minute
  (matching SOC-Lite's 600 per key). Excess events are counted as `throttled` and **not sent**.
- After an event is queued, a flush claims up to 100 due rows per batch, up to 3 batches, at most one flush every 1.5 s;
  concurrent instances never take the same row (`FOR UPDATE SKIP LOCKED`, 90 s lock).
- `POST /api/internal/soc/drain` (also accepts `GET`) lets a scheduler flush a backlog (up to 10 batches). It requires
  `Authorization: Bearer $CRON_SECRET`; it answers `404` when `CRON_SECRET` is unset or shorter than 16 characters and
  `401` for a wrong secret, and returns counts only (`claimed`, `sent`, `retried`, `dead`, `held`, `skipped`).

### How APORIA reacts to each SOC-Lite answer

| SOC-Lite answer | APORIA action |
|---|---|
| `201` | Rows `SENT` (if the response counts add up to the batch size; otherwise retry as `bad_response`) |
| `207` | Stored and duplicate rows `SENT`; rows named in `errors` without "safe to retry" become `DEAD` (`rejected:<location>`; locations are logged, never values); `failed` rows ("not stored (storage error); safe to retry") are retried |
| `422` | Whole batch `DEAD` (SOC-Lite returns `422` only when no event was valid); fixing is a code change |
| `401`, `400`, `403`, `404`, `405`, other unexpected statuses | **Hold** 15 minutes; no retry loop; health reports the code (`auth_rejected` for 401) |
| `413` | Batch halved and resent; a single oversized event is `DEAD` |
| `429` | Wait at least `Retry-After` (60 s if absent; capped at 1 hour) |
| `500`/`502`/`503`/`504`, network error, timeout | Up to 3 quick in-call retries, then persisted backoff; `Retry-After` honoured |

Backoff: base `1 s * 2^attempts` capped at 60 s, multiplied by a random factor between 1 and 2 (so a wait can reach
about 120 s). After **24 hours or 50 attempts** a row becomes `DEAD`. The outbox is capped per environment
(`SOC_OUTBOX_MAX_PENDING`, default 5000): when full, a new `info` or `low` event is dropped (`droppedOverflow`), and a
higher-severity event makes room by marking up to 20 of the oldest pending `info`/`low` rows `DEAD`. SOC-Lite's own
guidance (contract 6.3) is the convention these rules follow; SOC-Lite does not enforce any of it.

### SOC-Lite downtime and recovery

If SOC-Lite is down, unreachable or answering `5xx`, customers are unaffected (registration, sign-in and checkout were
verified to complete normally with SOC-Lite stopped). Events wait as `PENDING`; each new event, and the drain route,
retries the backlog. When SOC-Lite is back, rows are delivered oldest first with their **original timestamps and
fingerprints**: SOC-Lite stores each once. Detection measures windows in event time, and also evaluates recently stored
events with older timestamps (late-arrival window, one hour by default); events delayed beyond that are stored and
searchable but may not take part in a rule's window. Alerts for the missed period appear after the backlog is delivered
and detection has run. Events older than 24 hours in the outbox, or beyond the cap, are lost by design and counted. Verified
end to end: with SOC-Lite stopped, 3 refused checkouts and 3 admin refusals were queued, delivered after restart, stored
once and detected once each ([ecommerce-e2e-validation.md](ecommerce-e2e-validation.md)).

SOC-Lite's in-memory rate limiter resets on a backend restart.

## 8. Validation and rejection behaviour

SOC-Lite validates **each event on its own**; one bad event does not fail the batch (contract 6.1 and 8).

| Result | Status | Body |
|---|---|---|
| All stored or duplicates | `201` | `{accepted, duplicates, rejected: 0, failed: 0, errors: [], errors_truncated: false}` |
| Some rejected or failed | `207` | Counts plus `errors: [{index, errors: [{loc, msg}]}]` (at most 100; submitted values are never echoed) |
| No valid event, none failed | `422` | Same body shape |
| Nothing stored, valid events failed storage | `503` with `Retry-After: 5` | Same body shape |
| More than 500 events or body over 1 MiB | `413` | Problem body |
| Rate limit (600 events per key per minute, counted before validation) or too many bad keys | `429` with `Retry-After` | Problem body |

Rejected reasons that are rejections of a single event: unknown field, naive or out-of-range timestamp, bad IP, bad
`action`/`source_app` pattern, metadata violating its limits (including a key containing `.`), a `source_app` outside
`allowed_apps`. An empty `events` list or a malformed body fails the whole request with `422`.

## 9. The event catalogue as it reaches SOC-Lite

Verified against `src/lib/security-events/catalog.ts` and `detection/rules/ecommerce.py`. APORIA kinds that share the
wire `action` `login` are distinguished by `outcome`. A rule only reads events of its own category. Thresholds are
defaults and are matching events per account (else per address) within the window; see
[ecommerce-detection-coverage.md](ecommerce-detection-coverage.md).

| `action` | category | outcome | severity | `source_app` | Event-specific metadata | SOC-Lite rules that read it |
|---|---|---|---|---|---|---|
| `login` (success) | authentication | success | info | aporia-web | `session_ref` | `auth.success_after_failures`, `auth.multiple_source_ips`, `auth.unusual_source_ip`, geo rules (opt-in) |
| `login` (failure) | authentication | failure | low | aporia-web | `reason` `invalid_credentials` | `auth.repeated_failed_login` (5 low, 10 medium per 5 min), `auth.brute_force` (20), `auth.password_spray`, `auth.distributed_brute_force`, slow variants (opt-in) |
| `account_registered` | other | success | info | aporia-web | `email_domain`, `marketing_opt_in` | none (stored only) |
| `email_verified` | other | success | info | aporia-web | none | none |
| `email_verification_failed` | other | failure | low | aporia-web | `reason` | none |
| `password_reset_requested` | authentication | unknown | info | aporia-web | `delivery` | none (outcome `unknown` is ignored by login rules) |
| `password_reset_completed` | other | success | info | aporia-web | none | none |
| `password_reset_failed` | other | failure | low | aporia-web | `reason` | none |
| `auth_rate_limited` | web | failure | medium | aporia-web | `endpoint`, `status_code` 429 | `ecommerce.auth_rate_limit_abuse` (3 low, 10 medium, 30 high per 10 min); `events.high_volume` counts it as any event |
| `admin_access_denied` | web | failure | medium | aporia-admin | `reason` `forbidden`, `role`, `permission` | `ecommerce.admin_access_abuse` (3 medium, 10 high per 10 min); `access.repeated_denied` (10 low, 30 medium, 100 high per 5 min per address) |
| `admin_action_denied` | web | failure | medium | aporia-admin | `reason` (`forbidden` or `unauthenticated`), `permission`, `role` | same two rules; shares the `ecommerce.admin_access_abuse` count with `admin_access_denied` |
| `customer_resource_access_denied` | web | failure | medium | aporia-web | `reason` `not_owner`, `resource`, `owner_differs` | `ecommerce.resource_access_probing` (3 medium, 10 high); `access.repeated_denied` |
| `admin_action` | system | success | info, raised to low/medium/high (APORIA uses medium for archive, cancel, stock removal) | aporia-admin | `audit_action`, `entity`, `entity_ref`, `actor_role` | **none** (see section 13) |
| `checkout_failed` | other | failure | low | aporia-web | `reason`, `order_ref`, `item_count` | `ecommerce.checkout_failure_burst` (3 low, 6 medium, 12 high per 10 min) |
| `checkout_flagged` | other | unknown | medium | aporia-web | `reason` (`repeated_failures` or `new_account_high_value`), `signals`, counts, `order_ref`, `order_total_minor`, `currency`, `account_age_minutes` | `ecommerce.checkout_flagged` (1 medium, 3 high per 30 min) **except** `reason = repeated_failures`, which is left to `checkout_failure_burst` so one episode raises one alert |
| `inventory_manipulation_attempt` | other | failure | medium | aporia-web | `reason`, `sku` (APORIA sends the product id), `requested_quantity`, `max_per_line` | `ecommerce.inventory_manipulation` (2 low, 5 medium, 15 high per 10 min) |
| `order_transition_rejected` | other | failure | low, medium when a customer attempts a staff-only transition | aporia-web | `reason`, `order_ref`, `to_status`, `actor_kind` | `ecommerce.order_transition_abuse` (3 low, 6 medium, 15 high per 10 min) |
| `integration_check` | system | success | info | aporia-admin | none | none (a connectivity probe; must never alert) |

APORIA does not report logout, ordinary browsing, cart changes outside refused ones, successful checkouts, coupons,
payments or session anomalies (the features do not exist or are deliberately not reported). The catalogue above is what
APORIA's code can emit; the contract's section 7 examples (`payment_failed`, `coupon_abuse_suspected`,
`session_anomaly`) are generic illustrations that APORIA does not send. The seven `ecommerce.*` rules exist only in a
SOC-Lite build that contains Day 24; an older SOC-Lite still stores everything.

## 10. How alerts relate to the integration

Alerts are advisory and keyed by (rule, entity, window); re-delivered events (same fingerprint) cannot inflate a count, and
late events merge into the same alert. Alerts of medium severity or above that share an account handle or address within an
hour correlate into one incident ([alerts-and-incidents.md](alerts-and-incidents.md)). Detection runs on SOC-Lite's schedule
or on demand (`POST /api/v1/detection/run`, admin), so an alert follows an event by up to one detection interval.

## 11. Integration health checks

| Check | Where | What it tells you |
|---|---|---|
| `pnpm soc:check` | APORIA repository | Sends one `integration_check` event straight to the endpoint and prints a verdict: `ACCEPTED`, refused (`auth_rejected`, `http_NNN`), or not reachable/busy. Exit 0 only when accepted. Never prints the key, URL path or response body. Needs `SOC_LITE_URL` and `SOC_LITE_API_KEY` |
| `GET /api/admin/soc/health` | APORIA, signed-in staff with `audit:read` (admin); `401` anonymous, `403` otherwise | `state` (`on`, `off`, `misconfigured`), `problems` (`url_missing`, `key_missing`, `url_invalid`, `url_has_credentials`, `insecure_url`, `key_malformed`), environment, endpoint **host** only, `https`, timeout; outbox `pending`/`sent`/`dead`, `oldestPendingAgeSeconds`, `lastSentAt`, `lastError`; process counters (`generated`, `enqueued`, `throttled`, `droppedNoIp`, `droppedInvalid`, `droppedOverflow`, `sent`, `retried`, `dead`, `lastFailureCode`, ...). No secret. Counters reset when the server instance restarts |
| Sources page / `GET /api/v1/sources` | SOC-Lite, analyst or admin | Per source: `status`, `active_keys`, `last_seen_at`, `last_error_at`, `last_error` (`rejected_events`, `storage_error`, `rate_limited`) and counters `batches`, `accepted`, `duplicates`, `rejected`, `failed`, `rate_limited` (numbers and codes only) |
| Events page / `GET /api/v1/events?source_app=aporia-web` | SOC-Lite | Proof that events arrive and are searchable (filters include `action`, `outcome`, `source_ip`, `source_app`, `username`) |

Signals to watch: APORIA `pending` growing or `oldestPendingAgeSeconds` large (SOC-Lite unreachable or held); `dead` growing
(rejections: inspect the code in `lastError` and the SOC-Lite source's `rejected` counter); `lastError` `auth_rejected` (key
revoked, expired or source disabled); `rate_limited` growing on the source.

## 12. Privacy summary

What is **never sent** (enforced in APORIA by a per-kind metadata allow-list, a redactor and tests that scan payloads and
logs; verified in the end-to-end privacy scan: 82 stored events, alerts, incidents, SOC-Lite and APORIA logs contained no
email address, password, cookie name, ingest key or cron secret):

- passwords or hashes, reset or verification tokens, session cookies and ids (only a keyed `session_ref` of the session
  row id), API keys, `Authorization` headers;
- payment data (APORIA's checkout is a test and takes no payment), request or response bodies, form contents, full URLs
  or query strings (only route templates);
- names, postal addresses, phone numbers and **email addresses** (the only email-derived values are the one-way
  `acct-` handle and, on registration, the email *domain*);
- `raw` and `destination_ip` are never populated; free text is never included (descriptions are fixed sentences).

The redactor replaces (never partially shows) any metadata string that looks like a long opaque token (40 or more
URL-safe characters), a JWT, `Bearer ...`, a cookie or `key=value` secret, the session cookie name, a Resend or
payment-provider key, a PEM header, anything containing `@`, a card-number-shaped digit run, or one of APORIA's own
secrets, and cuts strings to 200 characters. SOC-Lite itself does **not** detect or redact secrets or personal data in
events (contract section 9), and treats the handle as personal data for retention (30 days by default, counted from
ingestion) and access (analysts and admins).

## 13. Known limitations

- **`admin_action` has no rule.** It is stored and searchable, but only `username`, `status_code`, `method`, `path`,
  `user_agent` and `reason` of `metadata` are readable by rules; `audit_action`, `entity` and order values are not.
  Staff-side abuse (bulk price changes, stock removal by a compromised admin) is therefore not detected. A volume rule on
  legitimate admin work would mostly fire on busy staff.
- **Registration, verification, password-reset events and `integration_check` have no dedicated rule** by design. Their
  abuse surfaces through APORIA's rate limiter as `auth_rate_limited`.
- **Event throttle.** APORIA sends at most 30 events per (action, IP) per minute and 600 per process per minute. A large
  flood is therefore represented by a capped number of events (still far above every rule threshold, but counts in alerts
  are lower bounds), and throttled events are never sent or recovered.
- **Per-IP effects.** Many shoppers behind one NAT share a `source_ip`; address-level rules (`access.repeated_denied`,
  `auth.repeated_failed_login`, `ecommerce.auth_rate_limit_abuse` for account-less events, `events.high_volume`) cannot tell
  them apart, and APORIA's own sign-in limiter is per address. The client IP is only as trustworthy as APORIA's forwarding
  header (section 5).
- **No cross-account correlation by handle.** Account rules never merge accounts. One attacker rotating accounts from one
  address is seen only by address-based rules (`auth.password_spray` for logins, `ecommerce.auth_rate_limit_abuse`).
- **L1: failed sign-ins spread over several addresses are not detected by default.** Two failures from each of three
  addresses stay under the 5-per-address threshold; the account-level long-horizon rules are off by default and need at
  least 20 failures.
- **V3: anonymous scanning of `/admin` is never reported.** APORIA's proxy answers 404 before the application runs, so no
  event exists and SOC-Lite has no visibility. A forged or expired cookie *is* reported.
- **Detection is on a schedule**, so alerts appear after the next run, not instantly.
- **Single-process rate limiter** in SOC-Lite (resets on restart), and idempotency is per key (changes on rotation).
- **Trust.** SOC-Lite trusts the sender's action names, handles and severities; a compromised APORIA could send false
  events or suppress real ones. `allowed_apps` limits which services a key can speak for, not what it says.
- **Not verified:** real production traffic volumes and a TLS deployment (both validations used an isolated local stack over
  plain HTTP on loopback).

## 14. Compatibility rule

[ecommerce-integration-contract.md](ecommerce-integration-contract.md) is the compatibility baseline for this integration,
and the Day 24 rules were added without changing it (one optional normalized field, `reason`, and seven additive rules).
**Do not break the contract.** Do not change: the endpoint path and `X-API-Key` header; the field names, enums, patterns and
limits in section 5; the status codes and the response body of section 8; per-key fingerprint idempotency (first copy wins);
the meaning of `category`, `outcome` and `action` for the existing rules (3.5); the 600-events-per-key default and the
`failed`/`rejected` semantics APORIA's retry logic depends on. Changes must be additive (new optional fields, new rules,
new actions) and must keep the contract test `backend/tests/integration/test_ecommerce_contract.py` and the e-commerce
detection tests passing. A breaking change needs a new versioned contract and a coordinated APORIA release.

## 15. Short end-to-end test recipe

This reproduces the validated setup with an isolated SOC-Lite stack (own Compose project, network and volumes; your own
SOC-Lite is not touched) and the APORIA production build. All values are generated into private files and never printed.
The authoritative, step-by-step version is `docs/FINAL-DEMO-SCRIPT.md` in the APORIA repository
(`~/Projects/ecommerce-platform`); the helpers are `scripts/soc-lab/stack.sh` and `scripts/soc-lab/aporia.sh` there.

```bash
cd ~/Projects/ecommerce-platform
docker build -t aporia-demo-backend:test ~/Projects/soc-lite/backend
docker build -t soc-lite-frontend:local  ~/Projects/soc-lite/frontend      # if not already present
export LAB=/tmp/aporia-demo PROJECT=aporia-demo-e2e FRONTEND_PORT=18094
IMAGE=aporia-demo-backend:test scripts/soc-lab/stack.sh up      # stack, admin, source aporia-test (allowed_apps), key
BETTER_AUTH_SECRET=$(openssl rand -hex 32) BETTER_AUTH_URL=http://localhost:3100 pnpm build
scripts/soc-lab/aporia.sh start                                  # APORIA on :3100 wired to the lab
SOC_LITE_URL=http://127.0.0.1:$FRONTEND_PORT SOC_LITE_API_KEY="$(cat $LAB/ingest.key)" pnpm soc:check
#   expected: result: ACCEPTED by SOC-Lite (authentication and schema OK).
eval "$(scripts/soc-lab/aporia.sh env)"
PW_FINAL_DEMO=1 pnpm exec playwright test --project=journeys final-demo
scripts/soc-lab/aporia.sh stop; scripts/soc-lab/stack.sh down
```

`stack.sh up` registers the source `aporia-test` (`kind generic_http`, `allowed_apps` `aporia-web`, `aporia-admin`) and one
key through the API exactly as in section 2, and creates the lab administrator with `python -m app.cli create-admin`.
Then, in the SOC-Lite UI (sign in as the lab admin; navigate with the sidebar, do not reload) check **Sources** (counters,
`last_seen_at`), **Events** (`source_app` `aporia-web`/`aporia-admin`, `username` `acct-...`, no email) and, after
`POST /api/v1/detection/run`, **Alerts** and **Incidents**. A wrong key (`SOC_LITE_API_KEY=wrong pnpm soc:check`) must print
`auth_rejected` and store nothing.
