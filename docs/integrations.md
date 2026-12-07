# External log sources: registry and integration guide

SOC-Lite accepts structured security events over one authenticated HTTP endpoint,
`POST /api/v1/ingest/events`. The **source registry** gives every sender an identity, binds API
keys to it, and reports its health. This page says what exists, how to use it, and, just as
important, **what has and has not been tested**.

For a web application that reports its own security events (login, checkout, admin activity), the
conventions, retry behaviour and privacy rules are in
[ecommerce-integration-contract.md](ecommerce-integration-contract.md). It adds no endpoint; it
describes how to use this one.

## Verification status

| Integration | Status |
|---|---|
| **Generic HTTP JSON producer** (anything that can `POST` JSON with an `X-API-Key` header, e.g. `curl`, a script) | **Verified end to end.** Automated test `backend/tests/integration/test_source_e2e.py` runs the exact payloads in this document through registration, key issue, ingestion, detection, the dashboard API and the SSE stream. The same flow was also run against the Docker Compose stack behind nginx using an equivalent HTTP client (Python standard library, **not** the literal `curl` commands shown here; see "Compose smoke test" at the end). |
| Filebeat / Elastic Agent, Fluent Bit / Fluentd, Logstash, Vector, rsyslog / syslog-ng, Windows Event Forwarding, cloud audit logs, EDR/firewall vendors | **Not implemented and not tested.** There are no adapters, parsers or format converters. A sender would first have to transform its output into the event format below. Treat any such integration as unverified until it has its own end-to-end test. |
| `kind` values (`agent`, `syslog_forwarder`, `webhook`, ...) | **Labels only.** Choosing one does not enable any behaviour. |

## Concepts

- **Source**: the registered identity of a sender (`name`, `kind`, `description`, `status`,
  optional `allowed_apps`). Names are lowercase, `a-z 0-9 . _ -`, 2-63 characters, unique.
- **API key**: a secret credential. A key may be **bound to one source** (`source_id`); events
  ingested with it are stamped with that source. Keys not bound to a source (created through
  `POST /api-keys` before the registry existed) keep working unchanged and appear in no source's
  metrics.
- **Status**: `active` or `disabled`. A disabled source's keys are rejected immediately, with the
  same `401` a wrong key gets (the reason is audited, not disclosed). Re-enabling restores them.
- **`allowed_apps`** (optional allow-list): when non-empty, an event whose `source_app` is not
  listed is rejected (`422`/`207`, location `source_app`) and counted as rejected. Entries are
  lower-cased, trimmed and de-duplicated, and must match the event `source_app` pattern
  (`a-z 0-9 . _ -`, starting with a letter or digit, at most 64 characters). Before Day 14 an upper-case
  entry such as `Nginx` was accepted and could never match; ingestion now compares case-insensitively, so
  sources saved that way work without a migration.
- **Health**: per source, `last_seen_at`, `last_error_at`, `last_error` (a code:
  `rejected_events`, `storage_error` or `rate_limited`) and counters `batches`, `accepted`,
  `duplicates`, `rejected`, `failed`, `rate_limited`. Counters hold numbers and codes only, never
  event content. They are updated best effort: a failure to write them never fails an ingest, so
  treat them as accurate operational indicators, not an accounting ledger.

## Who may do what

| Action | Role |
|---|---|
| List sources, view a source and its metrics and key prefixes | analyst or admin |
| Register or edit a source, enable/disable it, issue or rotate its keys, revoke keys | admin |
| Send events | the API key (scope `ingest:write`) |

Key values are returned **once**, in the response that creates them, with `Cache-Control:
no-store`. They are stored only as SHA-256 hashes and never appear in lists, audit records or
logs. Do not paste real keys into tickets, chat or version control.

## Step by step (curl)

Set these in your shell (use your own values; `SOC_ADMIN_TOKEN` is the `access_token` from
`POST /auth/login`):

```bash
export SOC_URL="http://localhost:8080"        # the nginx entry point of the Compose stack
export SOC_ADMIN_TOKEN="<access token of an admin>"
```

1. **Register the source** (admin):

   ```bash
   curl -sS -X POST "$SOC_URL/api/v1/sources" \
     -H "Authorization: Bearer $SOC_ADMIN_TOKEN" -H "Content-Type: application/json" \
     -d '{"name":"edge-web-01","kind":"generic_http","description":"Edge web server log shipper","allowed_apps":["sshd","nginx"]}'
   ```

2. **Issue a key bound to it** (admin). Copy `api_key` from the response now; it is not shown again:

   ```bash
   curl -sS -X POST "$SOC_URL/api/v1/sources/<source_id>/keys" \
     -H "Authorization: Bearer $SOC_ADMIN_TOKEN" -H "Content-Type: application/json" \
     -d '{"name":"primary"}'
   export SOC_SOURCE_KEY="<api_key from the response>"
   ```

3. **Send events** (the sender; batches of up to `SOC_INGEST_MAX_BATCH_SIZE`, default 500):

   ```bash
   curl -sS -X POST "$SOC_URL/api/v1/ingest/events" \
     -H "X-API-Key: $SOC_SOURCE_KEY" -H "Content-Type: application/json" \
     -d @events.json
   ```

4. **Check health** (analyst or admin): `GET /api/v1/sources/<source_id>`.

### Response codes

`201` all stored; `207` some stored, some rejected (`errors` lists index and field, never values);
`422` none valid; `401` bad/revoked/expired key or disabled source; `413` body or batch too large;
`429` rate limit (per key; `Retry-After` is set); `503` storage error (nothing stored, safe to
retry). Re-sending an event with the same `fingerprint` and key is stored once.

## Event format

Required: `timestamp` (ISO-8601 **with timezone**, not more than 5 minutes in the future),
`category` (`authentication|network|web|process|file|system|other`), `action`, `severity`
(`info|low|medium|high|critical`), `description`, `source_ip`, `source_app`. Optional: `outcome`
(`success|failure|unknown`), `destination_ip`, `metadata` (small, flat-ish JSON; the detection
rules read `metadata.username` and `metadata.status_code`), `raw` (original line, max 8 KB),
`fingerprint` (idempotency key, `A-Za-z0-9._:-`, up to 128). Unknown fields are rejected.

### Example payloads

Timestamps below use `{{NOW-<seconds>}}` placeholders so the automated test can substitute
current times; replace them with real ISO-8601 timestamps (e.g. `2026-12-01T10:15:00Z`).

A failed SSH login (`events.json` with one event):

<!-- example: ssh-failure -->
```json
{
  "events": [
    {
      "timestamp": "{{NOW-30}}",
      "category": "authentication",
      "action": "ssh_login",
      "outcome": "failure",
      "severity": "medium",
      "description": "Failed SSH login for invalid user admin",
      "source_ip": "203.0.113.50",
      "destination_ip": "198.51.100.10",
      "source_app": "sshd",
      "metadata": {"username": "admin", "port": 22},
      "raw": "Dec  1 10:15:00 edge-web-01 sshd[912]: Failed password for invalid user admin from 203.0.113.50 port 51122 ssh2",
      "fingerprint": "edge-web-01:sshd:912:1"
    }
  ]
}
```

A web request event:

<!-- example: web-request -->
```json
{
  "events": [
    {
      "timestamp": "{{NOW-20}}",
      "category": "web",
      "action": "http_request",
      "outcome": "success",
      "severity": "info",
      "description": "GET /index.html returned 200",
      "source_ip": "198.51.100.77",
      "source_app": "nginx",
      "metadata": {"status_code": 200, "method": "GET"},
      "fingerprint": "edge-web-01:nginx:req-1"
    }
  ]
}
```

A burst that the built-in authentication-failure rule is expected to turn into an alert
(25 failures from one address; generate it with a loop in your sender, shown here as the shape
of each element):

<!-- example: burst-element -->
```json
{
  "timestamp": "{{NOW-60}}",
  "category": "authentication",
  "action": "ssh_login",
  "outcome": "failure",
  "severity": "medium",
  "description": "Failed SSH login for invalid user root",
  "source_ip": "203.0.113.9",
  "source_app": "sshd",
  "metadata": {"username": "root"},
  "fingerprint": "edge-web-01:burst:{{INDEX}}"
}
```

## Key rotation

Rotate without downtime:

1. `POST /api/v1/sources/<source_id>/keys/<key_id>/rotate` with `{"grace_hours": 24}` (0 to 168;
   default 24). The response contains the **new key value, once**.
2. Deploy the new key to the sender. During the grace period **both keys work**.
3. The old key stops working at its `expires_at` (immediately when `grace_hours` is 0). To cut it
   off sooner: `DELETE /api/v1/api-keys/<old_key_id>`.

Rotating a key that is already rotating out can only shorten, never extend, its deadline. Revoked
or expired keys cannot be rotated. A suspected leak: disable the source (`PATCH` `{"status":
"disabled"}`), then issue a fresh key and re-enable.

## Limitations (known)

- No adapters or format conversion exist; senders must produce the format above.
- Authentication failures (an unrecognised or wrong key) cannot be attributed to a source, so
  they appear in the audit log (`apikey.auth.failure`) and not in any source's metrics.
- Rate limiting is per API key and held in process memory (single process, ADR-0002); it resets
  on restart.
- Source metrics are best effort (see Concepts).
- There is no UI for the registry yet; use the API.
- Keys created before the registry are not bound to any source; bind by issuing a new key for a
  source and revoking the old one.
- Transport security (TLS) is the deployment's responsibility; the Compose stack serves plain
  HTTP on localhost only.

## Compose smoke test (what was actually run)

On 2026-12-01 a separate Compose project (own network, volume, images and port; throwaway
credentials; the normal `.env` and data were not used) was built and started, and a script made
**40 checks through nginx only** (the published frontend port, never the backend directly). All 40
passed:

- static frontend served with security headers; the JavaScript bundle contains no API key, JWT,
  MongoDB URI, PEM block or the admin password;
- login sets an `HttpOnly; SameSite=Strict; Path=/api/v1/auth` refresh cookie; refresh without the
  CSRF headers or from a foreign `Origin` is refused (403);
- register a source, issue a bound key, ingest through that key (201), source metrics and the
  dashboard summary reflect it, the `allowed_apps` list is enforced (422);
- key rotation with zero grace: the old key is rejected (401), the new one works;
- refresh rotates the cookie; an immediate replay of the old cookie is a 409;
- SSE through nginx: the stream opens, an ingest produces an `invalidate` hint **in under 2
  seconds** carrying topics only (so it is not buffered), logout ends the open stream with a
  `reauth` frame, and a separate stream stayed open for 45 s with keep-alives (past nginx's
  default 30 s read timeout).

It found and fixed one real defect (a duplicate `proxy_read_timeout` that stopped nginx from
starting). Not covered: a browser, TLS, more than one backend process, load, or any sender other
than a plain HTTP client. The container logs and audit trail were searched afterwards for the
admin password, API keys, JWTs, cookie values and the generated secrets: none were present.

Deployment note: refresh and logout require the page's origin in `SOC_CORS_ALLOWED_ORIGINS`
(for the Compose stack, e.g. `http://localhost:8080`), otherwise they return 403.
