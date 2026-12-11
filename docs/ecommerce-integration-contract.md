# External application integration contract (e-commerce)

This is the contract between SOC-Lite and **any external web application** that wants to report
security events. The first sender is the separate APORIA e-commerce application (see
[aporia-integration.md](aporia-integration.md)); nothing here is specific to it, and SOC-Lite
contains no e-commerce application code.

**Scope and honesty.** SOC-Lite has one ingestion endpoint, `POST /api/v1/ingest/events`. This
document describes **how that existing endpoint behaves** and the **conventions** an application
should follow so its events are useful. It adds no endpoint, field or rule. Where a statement is a
convention (a recommendation, not something SOC-Lite enforces) it says so. Every payload in
section 7 is run against the real API by `backend/tests/integration/test_ecommerce_contract.py`, so
the examples cannot drift from what is accepted. The examples are synthetic; the real APORIA storefront has
since been run end to end against this endpoint (see [ecommerce-e2e-validation.md](ecommerce-e2e-validation.md)).

## 1. Architecture

```mermaid
sequenceDiagram
    autonumber
    participant U as Shopper / attacker
    participant A as E-commerce app (server side)
    participant Q as App outbox (local queue)
    participant S as SOC-Lite API (HTTPS)
    participant D as Detection engine
    participant M as MongoDB (SOC-Lite only)

    U->>A: login, checkout, ... request
    A->>A: decide, respond to the shopper (never waits for SOC-Lite)
    A->>Q: enqueue normalized event (event id = fingerprint)
    loop batch every few seconds, up to 500 events
        Q->>S: POST /api/v1/ingest/events (X-API-Key)
        S->>S: authenticate key, source active, rate limit
        S->>S: validate each event independently
        S->>M: insert valid events (unique per key + fingerprint)
        S-->>Q: 201 / 207 / 4xx / 429 / 503 with per-event result
    end
    alt 429 or 503 or network error
        Q->>Q: keep events, wait Retry-After or backoff with jitter, resend same fingerprints
    else 207 with rejected events
        Q->>Q: drop or quarantine the rejected ones (fixing is a code change, not a retry)
    end
    D->>M: scheduled and on-demand rules read stored events
    D->>D: alerts, then incidents, then analyst UI
```

Rules of the boundary:

- The application talks to SOC-Lite **only over this HTTP API**. It never connects to SOC-Lite's
  MongoDB, never reads SOC-Lite's tables and never needs a database credential. (MongoDB is not
  published to the network by the Compose stack; do not change that for an integration.)
- Events go **server to server**. A browser or mobile app must never hold the key or call the
  ingest endpoint; report from your backend, which sees the trusted client IP and session state.
- Reporting is **fire and forget from the shopper's point of view**: a SOC-Lite outage, a `429` or a
  rejected event must never slow, block or fail a purchase or a login.
- SOC-Lite is application independent: it learns an application only through the fields below. A
  new application needs a new registered source and key, nothing else.

## 2. Authentication and permissions

| Item | Behaviour (verified in code and tests) |
|---|---|
| Header | `X-API-Key: <key>`. Not `Authorization`. |
| Scope | The only scope that exists is `ingest:write`. A key can send events and do nothing else: it cannot read events, alerts or any other resource. |
| Issuing | An **admin** registers a source (`POST /api/v1/sources`) and issues a key bound to it (`POST /api/v1/sources/{id}/keys`), in the UI (Sources page) or by API. The key value is shown **once**; SOC-Lite stores only its SHA-256 hash. |
| Source binding | A key bound to a source stamps every stored event with that source and is valid only while the source is `active`. A disabled source, a revoked key or an expired key all give the same `401`. |
| `allowed_apps` | Optional allow-list on the source. If set, an event whose `source_app` is not listed is rejected (location `source_app`). **Use it**: it turns the self-declared `source_app` into something an attacker who steals a different service's key cannot spoof. |
| Rotation | Admin rotates a key from the Sources page; the old key keeps working for a grace period (up to 168 h) then stops. Deploy the new key before the deadline. Idempotency is **per key** (section 4), so events re-sent after a rotation under the new key are not recognized as duplicates of events stored under the old one. |
| Transport | Use HTTPS to SOC-Lite. The stack's own nginx is plain HTTP on localhost; TLS must be terminated in front of it for anything that is not local (see [security.md](security.md)). The key is a bearer secret. |
| Failed keys | Presenting a bad key counts against the caller's IP: after 20 failures a minute that IP gets `429`. A misconfigured sender that retries a `401` in a tight loop will lock itself out. Valid keys are never throttled by other clients' failures. |
| Storage of the key | Secret manager or environment of the backend service. Never in source control, a browser bundle, a log line or an event. |

Recommended layout (convention): **one source per application and environment** (for example
`techstore-prod`, `techstore-staging`), each with its own key, so a staging bug cannot pollute
production data and a compromised key is contained and revocable on its own.

## 3. Event format

The body is `{"events": [ ... ]}` with 1 to 500 events and at most 1 MiB (both are configurable defaults: `SOC_INGEST_MAX_BATCH_SIZE`, 1 to 5000, and `SOC_INGEST_MAX_BODY_BYTES`, 1 KiB to 10 MiB; see [configuration.md](configuration.md)). **Unknown fields are rejected** (`extra="forbid"`): inside an event, per event (that event is reported in the `IngestResult` `errors` and the rest of the batch is stored); beside `events` in the request body, as a `422` `application/problem+json` for the whole request: there is no `user_id`, `session_id`, `method`, `route` or
`status` field. That context goes in `metadata` (section 3.3), and the detection rules read
specific `metadata` keys by name.

### 3.1 Fields

| Field | Required | Rule |
|---|---|---|
| `timestamp` | yes | ISO-8601 **with** a timezone (`Z` or an offset). Naive timestamps are rejected. Stored as UTC. Rejected if more than 5 minutes in the future or before the year 2000. |
| `category` | yes | `authentication`, `network`, `web`, `process`, `file`, `system` or `other`. |
| `action` | yes | `^[a-z0-9][a-z0-9._-]{0,63}$` after trimming and lower-casing. No spaces, slashes or colons. |
| `severity` | yes | `info`, `low`, `medium`, `high`, `critical`. Chosen by the sender. |
| `description` | yes | 1 to 1000 characters; control characters become spaces. Human-readable and shown to analysts: no secrets or personal data. |
| `source_ip` | yes | A valid IPv4 or IPv6 literal (normalized). **Required**: see 3.4. |
| `source_app` | yes | `^[a-z0-9][a-z0-9._-]{0,63}$`, lower-cased. The service inside the application (for example `shop-web`). |
| `outcome` | no | `success`, `failure`, `unknown` (default `unknown`). Detection depends on it, see 3.5. |
| `destination_ip` | no | A valid IP. |
| `metadata` | no | JSON object. At most 3 levels deep, 50 entries in total, strings up to 1024 characters, integers within 64-bit range, finite numbers. **Keys must be 1 to 64 characters and must not start with `$`, contain `.`** or contain control characters, so `cart.id` is rejected and `cart_id` is fine. |
| `raw` | no | Up to 8 KB, stored and visible in the event detail. **Do not use it for application events** (section 10). |
| `fingerprint` | no, but required by this contract | `^[A-Za-z0-9._:-]{1,128}$`. The idempotency key, section 4. |

### 3.2 Source application identification

Two different things identify the sender, and they are not equally trustworthy:

| | Set by | Trust |
|---|---|---|
| **Source** (registered name, key binding) | SOC-Lite admin, enforced at authentication | Cannot be changed by payload. Stamped on every event, used for health counters (`accepted`, `rejected`, `last_seen_at`, ...) on the Sources page. |
| **`source_app`** (payload field) | The sender | Self-declared. Trustworthy only when the source has `allowed_apps`. It is what appears in the Events UI and in detections. |

Convention: `source_app` is the service (`shop-web`, `shop-api`, `shop-admin`) and the registered
source is the application plus environment. Put the environment in `metadata.environment`
(`prod`, `staging`) as well, because the public event view shows `source_app` and `metadata` but not
the internal source id.

### 3.3 Metadata conventions

SOC-Lite does not enforce these names except where the rules read them (marked **R**). Keys use
`snake_case` with no dots.

| Key | Meaning | Notes |
|---|---|---|
| `username` **R** | The account the event concerns | The **only** account key the rules use. Lower-cased and cut to 64 characters when read. Use a stable account handle or internal account id, **not an email address** (section 10). Omit for anonymous activity: IP-based rules still count the event, account rules ignore it. |
| `status_code` **R** | HTTP status of the response, integer 100 to 599 | Drives denial detection (401 and 403). |
| `method` **R** | HTTP method | Read for web events. |
| `path` **R** | Route **template** or path, no query string | Up to 512 characters. Prefer the template (`/api/orders/{id}`) over the concrete URL. |
| `user_agent` **R** | Client user agent | Up to 256 characters. |
| `session_ref` | An opaque, non-reversible handle for the session | A keyed hash (for example the first 16 hex characters of an HMAC of the session id), **never the session cookie or token**. Lets an analyst correlate events from one session without being able to replay it. |
| `request_id` | Your own request/trace id | For joining with your application logs. |
| `environment` | `prod`, `staging`, ... | See 3.2. |
| `reason` | Short machine code for why | `bad_password`, `unknown_user`, `account_locked`, `card_declined`, ... Codes, not free text. |
| `origin` | `client` or `internal` | `internal` for server-originated events (see 3.4). |
| business references | `order_ref`, `cart_ref`, `coupon_ref`, `sku`, `quantity` | Opaque references, not customer data. |

### 3.4 Source IP and request context

`source_ip` is required and must be a real IP literal; a missing or malformed value rejects the
event. Therefore:

- Send the **client** address as your application sees it. Behind a CDN or reverse proxy, derive it
  only from forwarding headers set by proxies you control and configure as trusted; an unvalidated
  `X-Forwarded-For` lets an attacker choose the IP that all IP-based detection is keyed on, and
  also lets them frame another address.
- For events with no client (a scheduled job, an admin script) send the application server's own
  address and set `metadata.origin` to `internal`. Do not invent a placeholder address: it would
  be grouped into a real source in every IP-based rule.
- Private and loopback addresses are accepted and stored; they are never treated as external
  (GeoIP skips them).

### 3.5 How events reach the existing detection rules (important)

The rules read a small, fixed part of an event. Choosing `category`, `outcome` and `action`
carelessly can create false alerts or hide real ones.

| Detection input | Taken from | Consequence for the application |
|---|---|---|
| Failed authentication | `category = authentication` and `outcome = failure` | Feeds `auth.repeated_failed_login` (5 in 5 min), `auth.brute_force` (20), `auth.password_spray` and the slow-brute-force rule. Use it **only** for a wrong credential or equivalent. Do not use it for a password-reset request or a declined card. |
| Successful authentication | `category = authentication`, `outcome = success`, and the action not containing `logout`, `logoff`, `signout`, `sign-out` or `log-out` | Feeds `auth.success_after_failures`, `auth.multiple_source_ips`, `auth.unusual_source_ip` and the geographic rules. **Do not label account registration or password change as authentication success** (use `category = other`). |
| Denied access | not `authentication`, `outcome` is not `success`, and `status_code` is 401 or 403 **or** the action contains `denied`, `deny`, `forbidden`, `unauthorized` or `unauthorised` | Feeds `access.repeated_denied` (10 per IP in 5 min and up). Set `outcome` to `failure` for these. A denial event with `outcome = success` is not counted. |
| Web request rules | `category = web` **and** `action = http_request` | The `web.*` rules (traversal, scanning, 404 and 5xx bursts) are defined over nginx access-log requests. **Do not use `http_request` for business events**; use a specific action. Query strings never reach these rules. |
| E-commerce rules (Day 24) | `action` equal to one of the names in [ecommerce-detection-coverage.md](ecommerce-detection-coverage.md) (`checkout_failed`, `checkout_flagged`, `inventory_manipulation_attempt`, `order_transition_rejected`, `admin_access_denied`, `admin_action_denied`, `customer_resource_access_denied`, `auth_rate_limited`) **with the category given in that document** (`other` for the checkout, inventory and order-transition actions; `web` for the admin, customer-resource and rate-limit actions; a rule only reads events of its own category), grouped by `metadata.username` (else `source_ip`); `metadata.reason` is read to tell apart events that share an action | The seven `ecommerce.*` rules count these per account within a window. **Additive**: events with other actions are unaffected, and an application that does not use these action names simply never triggers them. `reason` must be `[a-z0-9_]`, at most 40 characters, or it is ignored. |
| Everything else | stored, searchable, charted | Registration, verification, password-reset, admin-change and connectivity events are **recorded and visible in Events, with no dedicated rule** (by design, see the coverage matrix). Only the generic `events.high_volume` rule (default 300 events per IP per minute) looks at them. |

## 4. Event IDs and idempotency

SOC-Lite assigns its own event id on storage; the sender never chooses it. The sender's handle on an
event is `fingerprint`.

- **Generate the fingerprint once, when the event is created**, and store it with the event in the
  outbox. Never recompute it on retry. A UUID is enough:
  `shop-web:prod:7f0c3b9e-2a41-4a77-9c1d-0b6e8f5d2a10` (at most 128 characters,
  `A-Za-z0-9._:-`).
- Uniqueness is **per API key**: SOC-Lite stores at most one event per (key, fingerprint). A second
  submission is counted as `duplicates` and returned as accepted. **The first copy wins**: a retry
  with the same fingerprint but different content is **not** applied.
- **Without a fingerprint, a retried event is stored again.** This contract therefore requires one
  on every event.
- A fingerprint is not scoped to a source or an application; two services sharing one key must not
  share fingerprints. Embedding `source_app` and `environment` in the fingerprint avoids that.
- Across a key rotation the namespace changes (see section 2). Finish re-sending the outbox before
  retiring the old key, or accept a few duplicates.

## 5. Timestamps and timezones

- Send the time the event **happened** (not the time it was sent), as ISO-8601 with an offset:
  `2026-12-01T10:15:00Z` or `2026-12-01T12:15:00+02:00`. Both are stored as UTC.
- A timestamp without a timezone is rejected. Python's `datetime.utcnow().isoformat()` produces
  one; use `datetime.now(timezone.utc).isoformat()`.
- Keep server clocks synchronized (NTP). More than 5 minutes ahead of SOC-Lite is rejected as
  `timestamp is in the future`, and the rules measure windows in event time, so skewed clocks
  shift detections.
- Delayed delivery is fine: detection also evaluates recently **stored** events that carry older
  timestamps (a late-arrival window, one hour by default). Events delayed by more than that are
  stored and searchable but may not take part in a rule's window. Retention is counted from the
  time of ingestion (30 days by default).

## 6. Responses, limits, retries

### 6.1 Response and error codes

The body is `{"accepted", "duplicates", "rejected", "failed", "errors": [{"index", "errors":
[{"loc", "msg"}]}], "errors_truncated"}`. Submitted values are never echoed; `index` is the event's
position in your request; at most 100 errors are listed.

| Status | Meaning | What the sender does |
|---|---|---|
| `201` | Every event was stored or recognized as a duplicate | Remove the batch from the outbox. |
| `207` | Some stored, some not. `rejected` events are invalid; `failed` events were valid but not stored (storage error) | Remove the stored and duplicate events. **Quarantine `rejected` ones** (resending cannot succeed; fix the code). Resend `failed` ones (listed with the message `not stored (storage error); safe to retry`). Resending the whole batch is also safe, because of fingerprints. |
| `422` | No event in the batch was valid (body is the `IngestResult` with per-event `errors`), or the request body itself is malformed or empty (body is `application/problem+json`; the two shapes differ) | Do not retry unchanged. Log the error locations (never the values), quarantine, fix. |
| `401` | Missing, wrong, revoked or expired key, key without scope, or disabled source (indistinguishable) | Do not retry in a loop (section 2, failed keys). Alert an operator and back off for minutes. |
| `413` | Body over the byte limit (default 1 MiB) or more events than the batch limit (default 500) | Split the batch. |
| `429` | Rate limit, or too many failed key attempts from your IP. `Retry-After` is set | Keep the events and wait at least `Retry-After` seconds. |
| `503` | Nothing was stored (no event accepted or duplicate) and at least one event failed to store, even if others in the batch were also rejected as invalid. The body is the `IngestResult`. `Retry-After: 5` | Keep the events; retry after the delay. |
| network error, timeout, `502`, `504` | SOC-Lite or its proxy unreachable. The outcome is unknown | Treat as retryable; safe because of fingerprints. |

### 6.2 Rate limits and batching

- Limit: **600 events per minute per API key by default** (`SOC_INGEST_RATE_LIMIT_PER_MINUTE`, set
  by the operator). It counts **events**, not requests, in a sliding window; **invalid and duplicate
  events count too**. It is kept in memory and resets when the backend restarts.
- The limit must be at least the batch size, so 500 events always fit when the window is empty.
  Ten events a second sustained is the default ceiling: an application with more traffic than that
  must either send only security-relevant events (the intended use), sample, or ask the operator to
  raise the limit. Do not report every page view.
- Batch by size and time: flush at 100 to 500 events or every 1 to 5 seconds, whichever is first.
  Smaller batches mean less to retry; one request per event wastes the limit on overhead.
- One bad event does not fail the batch: events are validated one by one.

### 6.3 Retry and backoff (sender-side behaviour; convention)

1. Retry only the retryable outcomes in the table above.
2. If `Retry-After` is present, wait at least that many seconds. Otherwise use exponential backoff
   starting at 1 s, doubling to a cap of 60 s, with random jitter of up to 100 %.
3. Resend **the same fingerprints**, never regenerate them.
4. Keep ordering loose: SOC-Lite sorts by event time; arrival order does not matter.
5. Bound the effort. After a limit (for example 24 hours, or a full queue) drop the **oldest
   low-severity events first** and count what was dropped.

### 6.4 When SOC-Lite is unavailable

SOC-Lite never pushes to the application and never depends on it, so an outage only delays
visibility. The application should:

- write events to a **local outbox** (a bounded in-memory queue plus an on-disk or database-backed
  spool if it cannot afford loss) **before** responding to the shopper, then send from a background
  worker;
- keep that spool bounded (size and age), so SOC-Lite being down for a week cannot fill the disk;
- expose its own metrics (queue depth, oldest event age, dropped events) so a silent reporting
  failure is noticed;
- fail open: checkout and login continue regardless.

Delivery guarantee: **at least once**, with duplicates removed on the SOC-Lite side by fingerprint.
Detections made during an outage appear late; alerts for the missed period appear once the backlog
is delivered and detection has run.

## 7. Event examples

Every block below is a single event as it would appear inside `{"events": [...]}`. The `{{NOW-n}}`
and `{{INDEX}}` placeholders are substituted by the contract test; in real code use the real time
and a real unique id. The usernames and addresses are invented; addresses come from the
documentation ranges (RFC 5737).

Common to all: `source_app` is `shop-web`, `shop-api` or `shop-admin`.

### Authentication

Successful login (`authentication`, `success`):

<!-- ecom-event: login-success -->
```json
{
  "timestamp": "{{NOW-120}}",
  "category": "authentication",
  "action": "login",
  "outcome": "success",
  "severity": "info",
  "description": "Customer login succeeded",
  "source_ip": "198.51.100.23",
  "source_app": "shop-web",
  "metadata": {"username": "cust-48213", "session_ref": "9b1f6c0a2d7e4f31", "request_id": "req-8f21", "environment": "prod", "method": "POST", "path": "/account/login", "status_code": 200, "user_agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"},
  "fingerprint": "shop-web:prod:login-success:0001"
}
```

Failed login (`authentication`, `failure`; counts toward brute-force rules):

<!-- ecom-event: login-failure -->
```json
{
  "timestamp": "{{NOW-110}}",
  "category": "authentication",
  "action": "login",
  "outcome": "failure",
  "severity": "low",
  "description": "Customer login failed: wrong password",
  "source_ip": "203.0.113.45",
  "source_app": "shop-web",
  "metadata": {"username": "cust-48213", "reason": "bad_password", "request_id": "req-8f22", "environment": "prod", "method": "POST", "path": "/account/login", "status_code": 401},
  "fingerprint": "shop-web:prod:login-failure:0001"
}
```

Repeated authentication failures are simply **many** of the event above, one per attempt, from the
same `source_ip`. The sender emits one event per failed attempt and lets the rules count; it should
not pre-aggregate. This is the shape of each element of such a burst (the contract test sends 25 of
them and expects `auth.repeated_failed_login` and `auth.brute_force`):

<!-- ecom-event: login-failure-burst -->
```json
{
  "timestamp": "{{NOW-60}}",
  "category": "authentication",
  "action": "login",
  "outcome": "failure",
  "severity": "low",
  "description": "Customer login failed: wrong password",
  "source_ip": "203.0.113.77",
  "source_app": "shop-web",
  "metadata": {"username": "cust-1001", "reason": "bad_password", "environment": "prod", "status_code": 401},
  "fingerprint": "shop-web:prod:burst:{{INDEX}}"
}
```

Password reset request. It is **not** a credential failure, so the outcome is `unknown`, which the
authentication rules ignore. Send the account handle, never the reset token or the email:

<!-- ecom-event: password-reset-request -->
```json
{
  "timestamp": "{{NOW-100}}",
  "category": "authentication",
  "action": "password_reset_requested",
  "outcome": "unknown",
  "severity": "info",
  "description": "Password reset requested",
  "source_ip": "203.0.113.45",
  "source_app": "shop-web",
  "metadata": {"username": "cust-48213", "environment": "prod", "delivery": "email"},
  "fingerprint": "shop-web:prod:reset-request:0001"
}
```

Account registration. Category `other`, so it is **not** read as a login success:

<!-- ecom-event: account-registered -->
```json
{
  "timestamp": "{{NOW-90}}",
  "category": "other",
  "action": "account_registered",
  "outcome": "success",
  "severity": "info",
  "description": "New customer account registered",
  "source_ip": "198.51.100.88",
  "source_app": "shop-web",
  "metadata": {"username": "cust-90417", "environment": "prod", "email_domain": "example.org", "marketing_opt_in": false},
  "fingerprint": "shop-web:prod:register:0001"
}
```

Suspicious account access. A successful login with signals the application itself computed (a new
device and a country change). The login rules see the success; the signal fields are for the
analyst:

<!-- ecom-event: suspicious-account-access -->
```json
{
  "timestamp": "{{NOW-80}}",
  "category": "authentication",
  "action": "login",
  "outcome": "success",
  "severity": "medium",
  "description": "Login from a new device and a new country, shortly after a failed attempt",
  "source_ip": "203.0.113.45",
  "source_app": "shop-web",
  "metadata": {"username": "cust-48213", "environment": "prod", "new_device": true, "new_country": true, "risk_signals": ["new_device", "new_country", "recent_failure"]},
  "fingerprint": "shop-web:prod:login-suspicious:0001"
}
```

Session anomaly. The same session reference used from two networks. `outcome` is `unknown`, so it
is not counted as a login:

<!-- ecom-event: session-anomaly -->
```json
{
  "timestamp": "{{NOW-70}}",
  "category": "authentication",
  "action": "session_anomaly",
  "outcome": "unknown",
  "severity": "medium",
  "description": "Session used from a second network within one minute",
  "source_ip": "203.0.113.45",
  "source_app": "shop-web",
  "metadata": {"username": "cust-48213", "session_ref": "9b1f6c0a2d7e4f31", "environment": "prod", "previous_ip": "198.51.100.23", "seconds_between": 42, "kind": "ip_change"},
  "fingerprint": "shop-web:prod:session-anomaly:0001"
}
```

### Shopping activity (stored and searchable; dedicated rules for a subset, see 3.5)

Unusual checkout:

<!-- ecom-event: unusual-checkout -->
```json
{
  "timestamp": "{{NOW-60}}",
  "category": "other",
  "action": "checkout_flagged",
  "outcome": "unknown",
  "severity": "medium",
  "description": "Checkout flagged: unusually large order from a new account",
  "source_ip": "203.0.113.45",
  "source_app": "shop-api",
  "metadata": {"username": "cust-48213", "environment": "prod", "order_ref": "ord-77310", "item_count": 14, "order_total_minor": 389900, "currency": "EUR", "account_age_minutes": 6, "shipping_differs_from_billing": true},
  "fingerprint": "shop-api:prod:checkout-flag:0001"
}
```

Repeated payment failures (one event per declined attempt; the card itself is never sent, only the
processor's decline code):

<!-- ecom-event: payment-failure -->
```json
{
  "timestamp": "{{NOW-50}}",
  "category": "other",
  "action": "payment_failed",
  "outcome": "failure",
  "severity": "low",
  "description": "Card payment declined",
  "source_ip": "203.0.113.45",
  "source_app": "shop-api",
  "metadata": {"username": "cust-48213", "environment": "prod", "order_ref": "ord-77310", "decline_code": "do_not_honor", "attempt": 4, "distinct_cards_in_session": 3},
  "fingerprint": "shop-api:prod:payment-failed:0001"
}
```

Coupon or discount abuse:

<!-- ecom-event: coupon-abuse -->
```json
{
  "timestamp": "{{NOW-45}}",
  "category": "other",
  "action": "coupon_abuse_suspected",
  "outcome": "failure",
  "severity": "medium",
  "description": "Single-use coupon applied repeatedly across new accounts from one address",
  "source_ip": "203.0.113.90",
  "source_app": "shop-api",
  "metadata": {"environment": "prod", "coupon_ref": "cpn-WELCOME10", "accounts_using_coupon": 9, "window_minutes": 10, "limit": 1},
  "fingerprint": "shop-api:prod:coupon-abuse:0001"
}
```

Inventory manipulation attempt (a cart quantity the API refused):

<!-- ecom-event: inventory-manipulation -->
```json
{
  "timestamp": "{{NOW-40}}",
  "category": "other",
  "action": "inventory_manipulation_attempt",
  "outcome": "failure",
  "severity": "medium",
  "description": "Cart quantity above stock and above the per-order limit was submitted",
  "source_ip": "203.0.113.90",
  "source_app": "shop-api",
  "metadata": {"username": "cust-31877", "environment": "prod", "sku": "GPU-4070-12G", "requested_quantity": 5000, "max_per_order": 2, "stock_on_hand": 37, "status_code": 422},
  "fingerprint": "shop-api:prod:inventory:0001"
}
```

### Authorization and administration

Unauthorized access to a customer resource (another customer's order). `outcome = failure` and an
action containing `denied`, so `access.repeated_denied` counts it; repeated from one address it
alerts (the test sends 12):

<!-- ecom-event: customer-resource-denied -->
```json
{
  "timestamp": "{{NOW-30}}",
  "category": "web",
  "action": "customer_resource_access_denied",
  "outcome": "failure",
  "severity": "medium",
  "description": "Customer attempted to read another customer's order",
  "source_ip": "203.0.113.66",
  "source_app": "shop-api",
  "metadata": {"username": "cust-31877", "environment": "prod", "method": "GET", "path": "/api/orders/{id}", "status_code": 403, "resource": "order", "owner_differs": true},
  "fingerprint": "shop-api:prod:resource-denied:{{INDEX}}"
}
```

Suspicious administrative action (an administrator changing prices in bulk, outside working
hours, from a new address). Category `system`, with the actor in `username`:

<!-- ecom-event: admin-action -->
```json
{
  "timestamp": "{{NOW-20}}",
  "category": "system",
  "action": "admin_bulk_price_change",
  "outcome": "success",
  "severity": "high",
  "description": "Administrator changed prices on 240 products outside business hours from a new address",
  "source_ip": "203.0.113.200",
  "source_app": "shop-admin",
  "metadata": {"username": "admin-07", "environment": "prod", "products_changed": 240, "avg_price_change_percent": -85, "outside_business_hours": true, "new_ip_for_admin": true, "session_ref": "c4a81e9d03b57f26"},
  "fingerprint": "shop-admin:prod:price-change:0001"
}
```

### A complete request and response

```http
POST /api/v1/ingest/events HTTP/1.1
Host: soc.example.internal
X-API-Key: <the source key, from your secret store>
Content-Type: application/json

{"events": [ <the login-failure event above>, <the payment-failure event above> ]}
```

```json
{"accepted": 2, "duplicates": 0, "rejected": 0, "failed": 0, "errors": [], "errors_truncated": false}
```

(`201 Created`.) With one invalid event (`cart.id` in metadata) and one good one, the answer is
`207`, and the error carries a location and message, never the value:

```json
{
  "accepted": 1, "duplicates": 0, "rejected": 1, "failed": 0,
  "errors": [{"index": 1, "errors": [{"loc": ["metadata"], "msg": "Value error, metadata keys must not start with '$' or contain '.' or control characters"}]}],
  "errors_truncated": false
}
```

Replaying an accepted event returns `201` with `"accepted": 0, "duplicates": 1`. A rate-limited
request returns `429` with a `Retry-After: <seconds>` header and an
`application/problem+json` body (`type`, `title`, `status`, `detail`, `request_id`).

## 8. Validation behaviour worth knowing

| Input | Result |
|---|---|
| Unknown field inside an event (`user_id`, `session_id`, `route`) | that event is rejected, location is the field; other events in the batch are stored |
| Naive timestamp | rejected |
| Timestamp more than 5 minutes ahead | rejected |
| `source_ip` missing or not an IP | rejected |
| `action` or `source_app` with an upper-case letter | accepted, lower-cased. With a space, slash or colon: rejected |
| `metadata` key containing `.` or starting `$` | rejected |
| `metadata` string over 1024 characters, nesting over 3, more than 50 entries | rejected |
| `source_app` outside the source's `allowed_apps` | rejected |
| Empty `events` list | `422` for the request |
| Duplicate fingerprint under the same key | counted in `duplicates`, not stored again |

SOC-Lite treats every field as attacker-influenced (a shopper controls a username or user agent):
it strips control characters, bounds sizes and never executes, renders or fetches anything derived
from an event. The UI escapes the text it shows.

## 9. Data SOC-Lite stores, and who sees it

Events are stored as sent, readable by analysts and admins in the Events page and API, and expire
after the retention period (30 days by default, counted from ingestion). Alerts and incidents copy
facts from events (IPs, usernames, counts). Audit records store neither event content nor keys.
**SOC-Lite does not detect or redact secrets or personal data in events.** Minimization is the
sender's job, which is why the next section is a hard rule rather than advice.

## 10. Privacy and sensitive-data minimization

**Never transmit** (any field, including `description`, `metadata` and `raw`):

- passwords, attempted passwords or password hashes; reset, verification or one-time tokens;
- session cookies, JWTs, API keys, `Authorization` headers or any other credential;
- payment card numbers, CVV, bank account numbers, full payment instruments or processor secrets;
- raw request or response bodies, form contents, full URLs with query strings (these carry tokens
  and personal data), uploaded files;
- full names, postal addresses, phone numbers and **email addresses** of customers.

**Send instead**: an internal account id or handle in `metadata.username`; a keyed-hash
`session_ref`; route templates; decline codes and reason codes; booleans and counts that describe
the suspicious behaviour (`owner_differs`, `distinct_cards_in_session`). An email *domain*
(`email_domain`) is the most that is needed to spot disposable-address signup waves.

Additional rules:

- **Do not populate `raw`.** It exists for collectors that ship original log lines and is shown in
  the event detail. A structured event has no raw line to preserve.
- The account handle is personal data under most privacy regimes even when it is not an email.
  Treat SOC-Lite's retention (30 days) and access (analysts and admins) as part of your own
  data-processing record, and use a pseudonymous account id if your policy requires it. The rules
  that group by account only need the value to be **stable**.
- Log nothing about events you send beyond counts, error locations and fingerprints.
- Never put real production data into a staging or demo SOC-Lite.

## 11. Limitations (what this contract does not give you)

- E-commerce detection is limited to the seven `ecommerce.*` rules of Day 24 (3.5). Payment, coupon
  and session-anomaly events are stored and searchable but have no rule. Of the examples in section 7,
  only "Unusual checkout" (action `checkout_flagged`, no `reason`) alerts from a single event: it raises
  one medium `ecommerce.checkout_flagged` alert. The "Inventory manipulation" and "Unauthorized access to a customer
  resource" examples use action names that Day 24 rules read, so repeated per account they also alert
  (`ecommerce.inventory_manipulation` from 2 events, `ecommerce.resource_access_probing` from 3, within 10 minutes);
  the other generic action names (`payment_failed`, `coupon_abuse_suspected`, `session_anomaly`, `admin_bulk_price_change`) are deliberately not matched.
  Further rules should be driven by real traffic.
- No first-class user, session or route fields. Context lives in `metadata`; only the keys marked
  **R** in 3.3 are read by rules.
- `source_ip` is mandatory, and its trustworthiness is the application's responsibility (3.4).
- The public event view does not show the internal source id; distinguish applications by
  `source_app` and `metadata.environment`.
- Idempotency is per key and only for events with a fingerprint (section 4).
- The rate limiter is in memory, per backend process, and resets on restart.
- There is no batch-level idempotency header, no acknowledgement of individual events beyond the
  response counts, no webhooks back to the application and no pull API for the application.
- No SDK is provided. A client is about forty lines (batch, POST, branch on the table in 6.1, spool,
  backoff), which the application's language ecosystem already has HTTP and retry libraries for;
  a maintained, untested copy here would add risk without removing work. APORIA built its
  own sender inside the application (outbox, batching, retries); see [aporia-integration.md](aporia-integration.md).
- The documented examples are verified with synthetic payloads against the real backend code and MongoDB in an automated
  test. The APORIA storefront was also run end to end against an isolated stack (Day 23 and 24); real traffic volumes and
  a TLS deployment have not been verified.

## 12. Related documents

[integrations.md](integrations.md) (source registry, key management, curl walkthrough) ·
[api-reference.md](api-reference.md#8-ingestion) (ingestion section) and [api.md](api.md) (error format) ·
[security.md](security.md) (API key controls and known gaps) ·
[architecture.md](architecture.md) · [roadmap.md](roadmap.md) ·
[aporia-integration.md](aporia-integration.md) · [ecommerce-detection-coverage.md](ecommerce-detection-coverage.md)

## 13. Verification against the implementations (Day 28)

Re-verified on 2026-12-11 against SOC-Lite (`backend/app/modules/ingestion`, `events`, `sources`, `api_keys`,
`detection/normalization.py`, `detection/rules/ecommerce.py`) and against the APORIA sender
(`src/lib/security-events`, `src/lib/soc`). Every promised behaviour (headers, scope, limits, status codes, idempotency,
retry guidance, privacy rules) matches the code and was **not** changed. Only descriptions that were factually
wrong or incomplete were corrected:

| Section | Was | Now |
|---|---|---|
| Intro, 1 (scope), 11 | The sender is "planned for Day 21"; "nothing tested against a real application"; "Day 21 may build" an SDK | APORIA is the first sender, was run end to end (Day 23 and 24), and built its own sender |
| 3.1 `metadata` | Keys only restricted for `$`, `.` and control characters | Keys must also be 1 to 64 characters (`MAX_META_KEY`, `events/schemas.py`) |
| 3.5 e-commerce row | Rules match by `action` | Rules also require the category (each rule scans only its own category) |
| 11 | Only "Unusual checkout" is matched by an e-commerce rule | Only it alerts alone; the inventory and customer-resource examples are matched too and alert when repeated |
