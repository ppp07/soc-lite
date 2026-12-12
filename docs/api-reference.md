# API Reference

> **Canonical endpoint reference.** Every route, role, request field, limit and status code
> below was checked against the FastAPI source (`backend/app/main.py` and
> `backend/app/modules/*/router.py`, their schemas and services). Design intent and conventions
> live in [api.md](api.md); the ingestion contract for external applications is in
> [ecommerce-integration-contract.md](ecommerce-integration-contract.md). If this file and the
> running OpenAPI schema disagree on a *schema*, the schema wins; if they disagree on *which
> status codes a route returns*, this file wins (the generated OpenAPI only declares `200`/`422`
> for most routes).

Examples use synthetic data only. `$BASE` is `http://localhost:8000`, `$TOKEN` is an access token
obtained from `POST /api/v1/auth/login`, and `$KEY` is a placeholder for an ingestion API key
(`soclite_<8 hex>_<43 characters>`). IDs such as `665f1c2e9a3b4c5d6e7f8a01` are invented.

## Contents

1. [Summary of all endpoints](#1-summary-of-all-endpoints)
2. [Global conventions](#2-global-conventions)
   - [Base path, OpenAPI and interactive docs](#21-base-path-openapi-and-interactive-docs)
   - [Authentication](#22-authentication)
   - [Roles and API-key scopes](#23-roles-and-api-key-scopes)
   - [Errors (RFC 7807)](#24-errors-rfc-7807)
   - [Pagination](#25-pagination)
   - [Filtering and time ranges](#26-filtering-and-time-ranges)
   - [Rate limits and body-size limits](#27-rate-limits-and-body-size-limits)
   - [Caching, ETag and CORS](#28-caching-etag-and-cors)
   - [Request IDs](#29-request-ids)
3. [System](#3-system)
4. [Authentication endpoints](#4-authentication-endpoints)
5. [Users](#5-users)
6. [API keys](#6-api-keys)
7. [Sources](#7-sources)
8. [Ingestion](#8-ingestion)
9. [Events](#9-events)
10. [Audit log](#10-audit-log)
11. [Detection rules and runs](#11-detection-rules-and-runs)
12. [Alerts](#12-alerts)
13. [Machine learning](#13-machine-learning)
14. [Incidents](#14-incidents)
15. [Response (simulated)](#15-response-simulated)
16. [Dashboard](#16-dashboard)
17. [Realtime stream (SSE)](#17-realtime-stream-sse)
18. [Limitations](#18-limitations)

---

## 1. Summary of all endpoints

67 operations are served in every environment, plus 3 documentation routes outside production
(section 2.1). Paths are relative to `/api/v1` unless they start with `/health` or `/ready`.
"Bearer" is `Authorization: Bearer <access token>`. "viewer+" means viewer, analyst or admin
(roles are hierarchical, section 2.3).

| # | Method | Path | Auth | Role / scope | Section |
|---|---|---|---|---|---|
| 1 | GET | `/health` (no prefix) | none | public | [3](#3-system) |
| 2 | GET | `/ready` (no prefix) | none | public | [3](#3-system) |
| 3 | GET | `/api/v1/health` | none | public | [3](#3-system) |
| 4 | POST | `/auth/login` | none (rate-limited) | public | [4](#4-authentication-endpoints) |
| 5 | POST | `/auth/refresh` | refresh cookie + CSRF headers | public | [4](#4-authentication-endpoints) |
| 6 | POST | `/auth/logout` | refresh cookie + CSRF headers | public | [4](#4-authentication-endpoints) |
| 7 | GET | `/auth/me` | Bearer | viewer+ | [4](#4-authentication-endpoints) |
| 8 | GET | `/users` | Bearer | admin | [5](#5-users) |
| 9 | POST | `/users` | Bearer | admin | [5](#5-users) |
| 10 | GET | `/users/assignable` | Bearer | analyst+ | [5](#5-users) |
| 11 | GET | `/users/{user_id}` | Bearer | admin | [5](#5-users) |
| 12 | PATCH | `/users/{user_id}` | Bearer | admin | [5](#5-users) |
| 13 | GET | `/api-keys` | Bearer | admin | [6](#6-api-keys) |
| 14 | POST | `/api-keys` | Bearer | admin | [6](#6-api-keys) |
| 15 | DELETE | `/api-keys/{key_id}` | Bearer | admin | [6](#6-api-keys) |
| 16 | GET | `/sources` | Bearer | analyst+ | [7](#7-sources) |
| 17 | POST | `/sources` | Bearer | admin | [7](#7-sources) |
| 18 | GET | `/sources/{source_id}` | Bearer | analyst+ | [7](#7-sources) |
| 19 | PATCH | `/sources/{source_id}` | Bearer | admin | [7](#7-sources) |
| 20 | POST | `/sources/{source_id}/keys` | Bearer | admin | [7](#7-sources) |
| 21 | POST | `/sources/{source_id}/keys/{key_id}/rotate` | Bearer | admin | [7](#7-sources) |
| 22 | POST | `/ingest/events` | `X-API-Key` | scope `ingest:write` | [8](#8-ingestion) |
| 23 | GET | `/events` | Bearer | viewer+ | [9](#9-events) |
| 24 | GET | `/events/{event_id}` | Bearer | viewer+ | [9](#9-events) |
| 25 | GET | `/audit` | Bearer | admin | [10](#10-audit-log) |
| 26 | GET | `/rules` | Bearer | viewer+ | [11](#11-detection-rules-and-runs) |
| 27 | GET | `/rules/{key}` | Bearer | viewer+ | [11](#11-detection-rules-and-runs) |
| 28 | PATCH | `/rules/{key}` | Bearer | admin | [11](#11-detection-rules-and-runs) |
| 29 | POST | `/detection/run` | Bearer | admin | [11](#11-detection-rules-and-runs) |
| 30 | GET | `/alerts` | Bearer | viewer+ | [12](#12-alerts) |
| 31 | GET | `/alerts/{alert_id}` | Bearer | viewer+ | [12](#12-alerts) |
| 32 | POST | `/alerts/{alert_id}/acknowledge` | Bearer | analyst+ | [12](#12-alerts) |
| 33 | POST | `/alerts/{alert_id}/status` | Bearer | analyst+ | [12](#12-alerts) |
| 34 | POST | `/alerts/{alert_id}/reopen` | Bearer | analyst+ | [12](#12-alerts) |
| 35 | PUT | `/alerts/{alert_id}/assignee` | Bearer | analyst+ | [12](#12-alerts) |
| 36 | POST | `/alerts/{alert_id}/notes` | Bearer | analyst+ | [12](#12-alerts) |
| 37 | GET | `/alerts/{alert_id}/history` | Bearer | viewer+ | [12](#12-alerts) |
| 38 | GET | `/ml/status` | Bearer | viewer+ | [13](#13-machine-learning) |
| 39 | POST | `/ml/run` | Bearer | admin | [13](#13-machine-learning) |
| 40 | PUT | `/alerts/{alert_id}/ml-feedback` | Bearer | analyst+ | [13](#13-machine-learning) |
| 41 | GET | `/incidents` | Bearer | viewer+ | [14](#14-incidents) |
| 42 | POST | `/incidents` | Bearer | analyst+ | [14](#14-incidents) |
| 43 | POST | `/incidents/correlate` | Bearer | admin | [14](#14-incidents) |
| 44 | GET | `/incidents/{incident_id}` | Bearer | viewer+ | [14](#14-incidents) |
| 45 | PATCH | `/incidents/{incident_id}` | Bearer | analyst+ | [14](#14-incidents) |
| 46 | PUT | `/incidents/{incident_id}/assignee` | Bearer | analyst+ | [14](#14-incidents) |
| 47 | POST | `/incidents/{incident_id}/status` | Bearer | analyst+ (reopening a closed incident: admin) | [14](#14-incidents) |
| 48 | POST | `/incidents/{incident_id}/alerts` | Bearer | analyst+ | [14](#14-incidents) |
| 49 | DELETE | `/incidents/{incident_id}/alerts/{alert_id}` | Bearer | analyst+ | [14](#14-incidents) |
| 50 | POST | `/incidents/{incident_id}/notes` | Bearer | analyst+ | [14](#14-incidents) |
| 51 | GET | `/incidents/{incident_id}/timeline` | Bearer | viewer+ | [14](#14-incidents) |
| 52 | GET | `/response/actions` | Bearer | viewer+ | [15](#15-response-simulated) |
| 53 | GET | `/response/playbooks` | Bearer | viewer+ | [15](#15-response-simulated) |
| 54 | POST | `/response/playbooks` | Bearer | admin | [15](#15-response-simulated) |
| 55 | GET | `/response/playbooks/{playbook_id}` | Bearer | viewer+ | [15](#15-response-simulated) |
| 56 | PATCH | `/response/playbooks/{playbook_id}` | Bearer | admin | [15](#15-response-simulated) |
| 57 | GET | `/response/executions` | Bearer | viewer+ | [15](#15-response-simulated) |
| 58 | POST | `/response/incidents/{incident_id}/executions` | Bearer | analyst+ | [15](#15-response-simulated) |
| 59 | GET | `/response/executions/{execution_id}` | Bearer | viewer+ | [15](#15-response-simulated) |
| 60 | POST | `/response/executions/{execution_id}/approve` | Bearer | admin | [15](#15-response-simulated) |
| 61 | POST | `/response/executions/{execution_id}/reject` | Bearer | admin | [15](#15-response-simulated) |
| 62 | POST | `/response/executions/{execution_id}/cancel` | Bearer | analyst+ (requester or admin) | [15](#15-response-simulated) |
| 63 | POST | `/response/executions/{execution_id}/run` | Bearer | analyst+ | [15](#15-response-simulated) |
| 64 | GET | `/dashboard/summary` | Bearer | viewer+ | [16](#16-dashboard) |
| 65 | GET | `/dashboard/timeseries` | Bearer | viewer+ | [16](#16-dashboard) |
| 66 | GET | `/dashboard/top` | Bearer | viewer+ | [16](#16-dashboard) |
| 67 | GET | `/stream` | Bearer | viewer+ | [17](#17-realtime-stream-sse) |

Not routes: the simulator, `/ingest/logs`, `/ingest/stats`, `/dashboard/mitre`, `DELETE /users/{id}`
and any model upload/training endpoint do **not** exist (the planned ones are tracked in
[api.md](api.md) and [roadmap.md](roadmap.md)).

---

## 2. Global conventions

### 2.1 Base path, OpenAPI and interactive docs

- The versioned API lives under `/api/v1` (setting `SOC_API_V1_PREFIX`; it must start with `/` and
  not end with `/`). The two probes `/health` and `/ready` are mounted **outside** the prefix;
  `/api/v1/health` is a second copy of the liveness probe.
- JSON in and out, `snake_case` field names, IDs are 24-character lowercase hex strings,
  timestamps are ISO-8601 UTC (`2026-12-01T10:15:00Z`).
- **OpenAPI and docs are development conveniences.** Through the Compose nginx, `/docs` and `/openapi.json` return the SPA `index.html` (200, `text/html`), not Swagger; use the backend port in development. `create_app()` sets
  `docs_url="/docs"` and `openapi_url="/openapi.json"` whenever `SOC_ENVIRONMENT` is not
  `production` (so `development` and `test`), and sets both to `None` in production. ReDoc is
  always off. Swagger UI also registers `/docs/oauth2-redirect`. In production these three
  routes return `404`.
- Use it in development: start the API
  (`uv run uvicorn app.main:app_factory --factory --reload`, see [development.md](development.md)),
  open `$BASE/docs`, click **Authorize** and paste an access token (Bearer) for normal routes, or
  an ingestion key for `POST /ingest/events` (`X-API-Key`).
- **Dump the schema without a server or a database.** `create_app()` builds the routes without
  running the lifespan, so no MongoDB connection is made and nothing is served (run it in a clean
  shell: `Settings` also reads `.env` files if present):

  ```bash
  cd backend
  SOC_ENVIRONMENT=development uv run python -c \
    "import json; from app.main import create_app; print(json.dumps(create_app().openapi(), indent=2))" \
    > /tmp/soc-lite-openapi.json
  ```

  `app.openapi()` works in any environment, including production settings, because only the HTTP
  routes `/docs` and `/openapi.json` are disabled there. Limitation: the generated schema lists
  only `200`/`201` and `422` for most routes; the real status codes (401, 403, 404, 409, 413, 429,
  503) are documented here, and `409`/`429` conditions are not in the schema at all.
- Route listing check (this is how the endpoint count above was verified; routers are lazily
  included in the installed FastAPI, so `app.routes` alone shows only the doc routes):
  `create_app().openapi()["paths"]` yields exactly 67 method/path pairs.

### 2.2 Authentication

There are three credentials; each endpoint accepts exactly one of them.

| Credential | Used by | Transport |
|---|---|---|
| Access token (JWT, HS256) | every human-facing route | `Authorization: Bearer <token>` |
| Refresh token (opaque) | `/auth/refresh`, `/auth/logout` only | `soc_refresh` cookie (HttpOnly) plus CSRF headers |
| API key | `POST /ingest/events` only | `X-API-Key: <key>` |

#### Login, access token and refresh cookie

1. `POST /auth/login` with `{username, password}` returns **in the body** an access token
   (`access_token`, `token_type: "bearer"`, `expires_in` seconds, `user`) and **sets a cookie**,
   `soc_refresh`, carrying the refresh token. The refresh token is never in a body.
2. Access tokens live `SOC_ACCESS_TOKEN_TTL_MINUTES` (default 15, range 1 to 60). Claims: `sub`,
   `role`, `iat`, `exp`, `jti`, `iss` (`soc-lite`), `aud` (`soc-lite-api`). The server re-reads the
   user from the database on every request, so a deactivated or demoted user loses access
   immediately, and any token issued before a password change, deactivation or reactivation is
   rejected (`401`).
3. The cookie: name `soc_refresh`, `Path=/api/v1/auth` (it is never sent to data endpoints),
   `HttpOnly`, `SameSite=Strict`, `Secure` in production (forced) or when
   `SOC_REFRESH_COOKIE_SECURE=true`, `Max-Age` = seconds until the idle expiry. Responses that set
   or clear it carry `Cache-Control: no-store`.
4. `POST /auth/refresh` (no body) validates the cookie, **rotates** it (a new cookie is set, the old
   token is marked used) and returns a fresh token body identical in shape to login. Rules:
   - Idle expiry slides: `SOC_REFRESH_IDLE_HOURS` (default 8) from each rotation. The absolute
     lifetime `SOC_REFRESH_ABSOLUTE_DAYS` (default 30) is fixed at login and never extends.
   - Presenting an already-rotated token **inside** `SOC_REFRESH_REUSE_GRACE_SECONDS` (default 10)
     is treated as a concurrent request: `409`, nothing revoked, the cookie is **not** cleared
     (the winning request just set a new one) and the caller should retry.
   - Presenting an already-rotated token **after** the grace window is treated as theft: the whole
     token family is revoked, open SSE streams of that user are ended, the response is `401` and
     the cookie is cleared. The event is audited as `auth.refresh.reuse_detected`.
   - Missing, unknown, expired, revoked cookies, or an owner that is no longer active, give `401`
     with the generic detail "Your session has expired. Please sign in again." and a cleared cookie.
5. `POST /auth/logout` revokes the presented token's whole family, ends that user's open streams,
   clears the cookie and returns `204`. It is idempotent: with a missing or unknown cookie it still
   returns `204` (it is audited with `had_session: false`).
6. **CSRF protection** on refresh and logout (cookie-authenticated routes) requires all of:
   header `X-Requested-With: soc-lite`; an `Origin` header whose value is in
   `SOC_CORS_ALLOWED_ORIGINS` (default `http://localhost:5173`); and no `Sec-Fetch-Site: cross-site`.
   Failure is `403` "Cross-site request rejected." and is audited as `authz.denied`.
7. Lockout: after `SOC_LOGIN_MAX_FAILURES` (default 5) consecutive wrong passwords the account is
   locked for `SOC_LOGIN_LOCKOUT_MINUTES` (default 15); while locked even the correct password is
   refused. Unknown user, wrong password, inactive and locked accounts all return the same `401`.
8. Administrator password changes, deactivation, reactivation and role changes revoke all of the
   user's refresh families.

```bash
# Log in, keep the refresh cookie in a jar
curl -sS -c cookies.txt -H 'Content-Type: application/json' \
  -d '{"username":"alice.analyst","password":"<example-password>"}' \
  "$BASE/api/v1/auth/login"

# Rotate the cookie and get a new access token (CSRF headers are mandatory)
curl -sS -b cookies.txt -c cookies.txt -X POST \
  -H 'Origin: http://localhost:5173' -H 'X-Requested-With: soc-lite' \
  "$BASE/api/v1/auth/refresh"
```

There is no public registration. The first administrator is created with
`python -m app.cli create-admin` (see [setup.md](setup.md)).

#### API-key authentication (ingestion)

- Header **`X-API-Key`** (not `Authorization`). Format `soclite_<8 hex prefix>_<secret>`, at most
  128 characters. Only a SHA-256 of the key is stored; the value is returned once, at creation or
  rotation, with `Cache-Control: no-store`.
- Scope: the only scope that exists is `ingest:write` (`Scope` enum). A key can call
  `POST /ingest/events` and nothing else; it is not accepted on any other route.
- A key is invalid (indistinguishable `401`) when it is malformed, unknown, revoked, lacks the
  scope, is past its `expires_at` (a rotated-out key), or is bound to a source that is not
  `active`.
- **Source allow-list.** A key issued through `/sources/{id}/keys` is bound to that source. Events
  from such a key are stamped with the source, and when the source has a non-empty
  `allowed_apps`, an event whose `source_app` is not in the list is rejected individually
  (error location `source_app`). Keys created with `POST /api-keys` are not bound to a source and
  have no allow-list.
- Failed-key throttle: a caller presenting a bad key counts against its client IP; after 20
  failures within a minute that IP gets `429` with `Retry-After`, for bad keys only. Valid keys are
  never throttled by other clients' failures. `last_used_at` is updated at most once a minute.

### 2.3 Roles and API-key scopes

Roles are hierarchical: `viewer` (1) < `analyst` (2) < `admin` (3). A route requiring a role
accepts it and every higher role. Every authenticated user is at least a viewer, so viewer routes
can never return `403`.

| Role | Can |
|---|---|
| `viewer` | read events, alerts, incidents, rules, dashboard, ML status, playbooks and executions, the stream |
| `analyst` | viewer plus: acknowledge/assign/annotate/resolve alerts, create and change incidents, give ML feedback, request and run simulated playbook executions, cancel your own, list `/users/assignable` and `/sources` |
| `admin` | analyst plus: users, API keys, source management, rules, `POST /detection/run`, `POST /incidents/correlate`, `POST /ml/run`, playbook management, approve/reject executions, the audit log, reopening a closed incident |

A denied role check returns `403` "Your role does not allow this action." and writes an
`authz.denied` audit record.

### 2.4 Errors (RFC 7807)

All errors from the application (including `404` for unknown routes, framework errors and
unhandled exceptions) are `application/problem+json`:

```json
{
  "type": "https://soc-lite.local/problems/validation-error",
  "title": "Validation failed",
  "status": 422,
  "detail": "Input should be less than or equal to 200",
  "instance": "/api/v1/events",
  "request_id": "3f2a9c1e5b7d4e8a9c0b1d2e3f4a5b6c",
  "errors": [
    {"loc": ["query", "limit"], "msg": "Input should be less than or equal to 200"}
  ]
}
```

| Field | Meaning |
|---|---|
| `type` | `https://soc-lite.local/problems/<slug>`; the URI is an identifier and is not served |
| `title` | short fixed title for the slug |
| `status` | HTTP status |
| `detail` | human-readable explanation; omitted when none |
| `instance` | request path (no query string) |
| `request_id` | same as the `X-Request-ID` response header |
| `errors` | validation only: list of `{loc, msg}`; submitted values are never echoed |

Slugs produced: `validation-error` (422), `unauthorized` (401), `permission-denied` (403),
`not-found` (404), `conflict` (409), `payload-too-large` (413), `rate-limited` (429),
`service-unavailable` (503), `internal-error` (500), and for framework errors the lower-cased HTTP
phrase (`method-not-allowed`, `bad-request`, ...).

| Status | When | Headers |
|---|---|---|
| 400 | `Content-Length` is not a number | |
| 401 | missing/invalid/expired bearer token, inactive user, wrong login, bad API key | `WWW-Authenticate: Bearer` (`ApiKey` on ingestion) |
| 403 | role too low; CSRF check failed; approving your own execution; cancelling someone else's; non-admin reopening a closed incident | |
| 404 | unknown resource **or malformed id in a path** (never a 500 or a 422); unknown route | |
| 405 | wrong method on a known path | `Allow` |
| 409 | state conflicts (see each endpoint): duplicates, invalid transitions, concurrent edits, run already in progress | `Cache-Control: no-store` on refresh conflicts |
| 413 | body over the limit, or ingestion batch over the event limit | |
| 422 | body/query/path validation, malformed or foreign cursor, business-rule validation | |
| 429 | rate limits | `Retry-After` (seconds) |
| 500 | unexpected error; body is generic, details only in server logs | |
| 503 | database unreachable or not configured; stream capacity; ingestion where nothing could be stored | `Retry-After: 5` for database errors |

Validation `loc` starts with `body`, `query` or `path` for request validation. Model-level checks
(for example "`from` must be earlier than `to`") appear with `loc` `["query"]` or `["body"]` and a
`Value error, ...` message. Exceptions to the format:

- `GET /ready` answers `503` with its own readiness body (not problem+json).
- `POST /ingest/events` answers `207`, and `422`/`503` when *no* event could be stored, with the
  ingest result body (section 8); `429`, `413`, `401` and malformed requests use problem+json.
- `GET /stream` frames and the `204` of logout have no problem body.

### 2.5 Pagination

Seven endpoints are cursor-paginated: `GET /events`, `/alerts`, `/incidents`, `/audit`,
`/alerts/{id}/history`, `/incidents/{id}/timeline` and `/response/executions`.

- Query: `limit` (integer 1 to 200, default 50) and `cursor` (opaque string, at most 200
  characters). Response: `{"items": [...], "next_cursor": "<opaque>" | null}`.
- `next_cursor` is `null` on the last page. There is **no total count**.
- The cursor encodes a position `(sort timestamp, id)` and the sort direction (keyset pagination,
  stable while new data arrives). Send back the same filters and the same `sort`: a cursor from
  the other sort order, or a malformed/oversized one, is `422` ("Cursor was issued for a different
  sort order." / "Invalid cursor."). Tampering can only move the position, never widen access.
- `/alerts/{id}/history`, `/incidents/{id}/timeline` and `/response/executions` are always newest
  first and have no `sort` parameter; the others accept `sort` (field names in section 2.6).
- Lists that are **not** paginated (bounded, returned whole as `{items}`): `/users`,
  `/users/assignable`, `/api-keys` (newest 500), `/sources`, `/rules`, `/response/playbooks`
  (at most 500), `/response/actions`.

### 2.6 Filtering and time ranges

Every query model rejects unknown parameters (`422`). Repeatable filters are sent as repeated
parameters (`?severity=high&severity=critical`, at most 5 values; `priority` at most 4;
`/response/executions` `status` at most 8). Values are matched by equality (or an anchored
range); there is no free-text search and no pattern matching.

`from` is inclusive, `to` is exclusive; both are ISO-8601 **with a timezone** (naive values are
`422`) and `from` must be earlier than `to`.

| Endpoint | Time field filtered by `from`/`to` | Sort values (`sort`) | Notes |
|---|---|---|---|
| `GET /events` | event `timestamp` | `-timestamp` (default), `timestamp` | `from` **required** with `method`, `status_code`, `status_class`, `path`, `path_prefix`, `host` or `username`; window at most 7 days (`to` defaults to now) |
| `GET /alerts` | alert `created_at` | `-created_at` (default), `created_at` | |
| `GET /incidents` | incident `created_at` | `-created_at` (default), `created_at` | |
| `GET /audit` | record `ts` | `-ts` (default), `ts` | admin only |
| `GET /alerts/{id}/history`, `GET /incidents/{id}/timeline` | none | newest first | only `limit`, `cursor` |
| `GET /response/executions` | none | newest first (`requested_at`) | no `from`/`to` |
| `GET /dashboard/*` | none: fixed 24 h window | n/a | no range parameters |

### 2.7 Rate limits and body-size limits

All limiters are in memory and per process: they reset on restart and are not shared between
workers. The client address is the socket peer, or the **last** `X-Forwarded-For` entry when the
peer is inside `SOC_TRUSTED_PROXIES` (empty by default: the header is ignored). Behind a reverse
proxy you must set it, otherwise every client appears as the proxy.

| Limit | Scope | Default | Setting | Response |
|---|---|---|---|---|
| Login attempts | client IP, every attempt counts | 10 / minute | `SOC_LOGIN_RATE_LIMIT_PER_MINUTE` | `429` |
| Refresh and logout calls | client IP, one shared counter | 30 / minute | `SOC_REFRESH_RATE_LIMIT_PER_MINUTE` | `429` |
| Failed API-key authentications | client IP | 20 / minute | fixed | `429` |
| Ingested events | API key, counted per **event** (valid, invalid and duplicate) | 600 / minute (sliding window) | `SOC_INGEST_RATE_LIMIT_PER_MINUTE` | `429` |

Startup refuses `SOC_INGEST_RATE_LIMIT_PER_MINUTE` smaller than `SOC_INGEST_MAX_BATCH_SIZE`.
`429` always carries `Retry-After` (seconds, at least 1).

Body limits are enforced before the body is parsed, on both the declared `Content-Length` and the
bytes actually received (chunked bodies cannot bypass them), for `POST`, `PUT` and `PATCH`:

| Path | Limit | Setting |
|---|---|---|
| `/api/v1/ingest/*` | 1,048,576 bytes (range 1 KiB to 10 MiB) | `SOC_INGEST_MAX_BODY_BYTES` |
| everything else | 65,536 bytes | fixed |

Over the limit: `413` `payload-too-large` ("Request body must not exceed N bytes."). Other
configurable limits (`SOC_INGEST_MAX_BATCH_SIZE` default 500, SSE subscriber caps) are described
where they apply; see [configuration.md](configuration.md).

### 2.8 Caching, ETag and CORS

- **No ETag or conditional requests exist** (`If-None-Match` is ignored; there are no `Last-Modified`
  headers). Responses are not marked cacheable. `Cache-Control: no-store` is set on: login,
  refresh, logout, API-key creation, source key creation and rotation, and the SSE stream.
- CORS: only the origins in `SOC_CORS_ALLOWED_ORIGINS` (explicit list, never `*`; HTTPS-only in
  production) with credentials allowed; methods `GET, POST, PUT, PATCH, DELETE, OPTIONS`; request
  headers `Authorization`, `Content-Type`, `X-Requested-With`, `X-Request-ID`; `X-Request-ID` is
  exposed to the browser; preflight cache `SOC_CORS_MAX_AGE_SECONDS` (default 600). The
  `X-API-Key` header is not in the allow-list: ingestion is for servers, not browsers.

### 2.9 Request IDs

Every response carries `X-Request-ID`. A client-supplied value is echoed only if it matches
`^[A-Za-z0-9._-]{1,64}$`; otherwise the server generates a 32-hex-character id. The same value is
in problem documents (`request_id`), access logs and audit records.

---

## 3. System

Public, unauthenticated, no database access except `/ready`.

### GET /health and GET /api/v1/health

Liveness. Response `200` (`HealthResponse`):

```json
{"status": "ok", "service": "SOC-Lite", "version": "0.1.0"}
```

`service` is `SOC_APP_NAME` and `version` the package version (the value above is illustrative).

### GET /ready

Readiness. **Not reachable through the Compose nginx entry point** (only `/health` and `/api/v1/*` are proxied; `/ready` returns 404 there, verified Day 29): call the backend directly. Runs the registered checks (`mongodb` when `SOC_MONGODB_URI` is set; the first
successful check also creates indexes). Check errors are logged, never returned.

- `200` `{"status": "ready", "checks": {"mongodb": "ok"}}`. With no database configured `checks`
  is `{}` and the status is `ready`.
- `503` `{"status": "not_ready", "checks": {"mongodb": "failed"}}` (readiness body, not problem+json).

```bash
curl -sS "$BASE/ready"
```

---

## 4. Authentication endpoints

Conventions are in [section 2.2](#22-authentication).

### POST /api/v1/auth/login

Exchange credentials for an access token and a refresh cookie. Auth: none. Rate limit: per IP.

Request (`LoginRequest`, unknown fields rejected):

| Field | Type | Constraints |
|---|---|---|
| `username` | string | 1 to 64 chars; trimmed and lower-cased server-side for lookup |
| `password` | string | 1 to 128 chars |

Response `200` (`TokenResponse`) plus `Set-Cookie: soc_refresh=...`, `Cache-Control: no-store`:

```json
{
  "access_token": "<jwt>",
  "token_type": "bearer",
  "expires_in": 900,
  "user": {
    "id": "665f1c2e9a3b4c5d6e7f8a01",
    "email": "alice@example.test",
    "username": "alice.analyst",
    "role": "analyst",
    "is_active": true,
    "created_at": "2026-11-20T09:00:00Z",
    "last_login_at": "2026-12-01T08:30:00Z"
  }
}
```

Statuses: `200`; `401` wrong username/password, inactive or locked account (one generic message
"Incorrect username or password."); `422` body validation; `429` per-IP limit; `503` database.

### POST /api/v1/auth/refresh

Rotate the refresh cookie. Auth: `soc_refresh` cookie plus CSRF headers. No request body.
Response `200`: same `TokenResponse` as login, new `Set-Cookie`.

Statuses: `200`; `401` missing/invalid/expired/revoked/reused token or owner gone (cookie cleared,
`WWW-Authenticate: Bearer`); `403` CSRF check failed; `409` concurrent use of the same token within
the grace window (retry once with the cookie the other request set); `429`; `503`.

### POST /api/v1/auth/logout

Revoke the token family, clear the cookie. Auth: cookie plus CSRF headers. No body. Response `204`
(empty). Statuses: `204` (also without a valid cookie); `403` CSRF; `429`; `503`.

### GET /api/v1/auth/me

Current user. Auth: Bearer, any role. Response `200` `UserPublic` (fields as in the login example's
`user`). Statuses: `200`, `401`, `503`.

```bash
curl -sS -H "Authorization: Bearer $TOKEN" "$BASE/api/v1/auth/me"
```

---

## 5. Users

There is no public registration; users are created by an admin. The password hash never leaves the
service layer. Password policy (create and change): 12 to 128 characters, not on the bundled
common-password list, at least 4 distinct characters, must not contain the username
(case-insensitive); violations are `422` with a plain message.

`UserPublic`: `id`, `email`, `username`, `role` (`viewer|analyst|admin`), `is_active`, `created_at`,
`last_login_at` (nullable).

### GET /api/v1/users

Admin. Returns every user, not paginated: `{"items": [UserPublic, ...]}`. Statuses: `200`, `401`,
`403`, `503`.

### POST /api/v1/users

Admin. Create a user. Request (`UserCreate`, unknown fields rejected):

| Field | Type | Constraints |
|---|---|---|
| `email` | string | valid e-mail address, stored lower-cased |
| `username` | string | trimmed and lower-cased, then `^[a-z0-9._-]{3,32}$` |
| `password` | string | 1 to 128 chars plus the policy above |
| `role` | enum | `viewer` (default), `analyst`, `admin` |

```bash
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"email":"bob@example.test","username":"bob.viewer","password":"<example-password>","role":"viewer"}' \
  "$BASE/api/v1/users"
```

Response `201` `UserPublic`. Statuses: `201`; `409` e-mail or username already exists; `422`
validation or password policy; `401`, `403`, `413`, `503`. Audited as `user.create`.

### GET /api/v1/users/assignable

Analyst+. Active analysts and admins for assignment pickers, without e-mail or login state:

```json
{"items": [{"id": "665f1c2e9a3b4c5d6e7f8a01", "username": "alice.analyst", "role": "analyst"}]}
```

Statuses: `200`, `401`, `403`, `503`.

### GET /api/v1/users/{user_id}

Admin. One `UserPublic`. `404` for an unknown or malformed id.

### PATCH /api/v1/users/{user_id}

Admin. Partial update (`UserUpdate`, unknown fields rejected, at least one change expected):

| Field | Type | Notes |
|---|---|---|
| `email` | string | audited as `user.email_change`; duplicate is `409` |
| `role` | enum | audited as `user.role_change`; revokes the user's sessions |
| `is_active` | boolean | deactivate/reactivate; either direction invalidates earlier tokens and revokes sessions |
| `password` | string | policy as above; resets the failed-login counter and lockout, invalidates earlier tokens, revokes sessions |

Guard rails (`409`): you cannot demote or deactivate **your own** admin account ("You cannot demote
or deactivate your own account."), and the last active administrator cannot be demoted or
deactivated ("At least one active administrator must remain."). A body that changes nothing returns
the unchanged user. Response `200` `UserPublic`. Statuses: `200`, `404`, `409`, `422`, `401`, `403`,
`413`, `503`.

---

## 6. API keys

Admin only. Keys created here are unbound ingestion credentials (no source, no allow-list).
Prefer keys issued per source ([section 7](#7-sources)).

`ApiKeyPublic`: `id`, `name`, `key_prefix` (the 8-hex segment), `scopes` (`["ingest:write"]`),
`created_at`, `last_used_at` (nullable), `revoked`, `source_id` (nullable), `expires_at`
(nullable; set when rotated out).

### GET /api/v1/api-keys

`{"items": [ApiKeyPublic, ...]}`, newest first, at most 500, **never** including key values.

### POST /api/v1/api-keys

Request (`ApiKeyCreate`, unknown fields rejected):

| Field | Type | Constraints |
|---|---|---|
| `name` | string | 1 to 80 chars, `^[A-Za-z0-9 ._-]+$` |
| `scopes` | array of enum | default `["ingest:write"]`, at least one; only `ingest:write` exists |

```bash
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"lab-forwarder"}' "$BASE/api/v1/api-keys"
```

Response `201` (`ApiKeyCreated` = `ApiKeyPublic` + `api_key`), `Cache-Control: no-store`. The
`api_key` is the **only** time the full value is visible:

```json
{
  "id": "665f2a0b9a3b4c5d6e7f8b02",
  "name": "lab-forwarder",
  "key_prefix": "a1b2c3d4",
  "scopes": ["ingest:write"],
  "created_at": "2026-12-01T09:00:00Z",
  "last_used_at": null,
  "revoked": false,
  "source_id": null,
  "expires_at": null,
  "api_key": "soclite_a1b2c3d4_<43-character-secret>"
}
```

Statuses: `201`, `422`, `401`, `403`, `413`, `503`. Audited as `apikey.create`.

### DELETE /api/v1/api-keys/{key_id}

Revoke a key (also works for source-bound keys; takes effect on the next request). Response `204`.
Repeating it is harmless (`204`). `404` if the id is unknown or malformed. Audited as `apikey.revoke`.

---

## 7. Sources

A *source* is the registered identity of something that sends events. `kind` is a label only
(registering a kind does not mean an integration ships; see [integrations.md](integrations.md)).
Reads need analyst+, writes need admin. Key values are returned once.

`SourceOut`: `id`, `name`, `kind` (`generic_http|agent|syslog_forwarder|webhook|other`),
`description`, `status` (`active|disabled`), `allowed_apps` (list), `created_by`, `created_at`,
`updated_at`, `last_seen_at`, `last_error_at`, `last_error` (a short code such as
`rejected_events`, never event content), `stats` (`batches`, `accepted`, `duplicates`, `rejected`,
`failed`, `rate_limited`), `active_keys` (count of non-revoked, non-expired keys).
`SourceDetail` adds `keys: [ApiKeyPublic]` (newest first, at most 100).

### GET /api/v1/sources

Analyst+. `{"items": [SourceOut, ...]}`, not paginated. Statuses: `200`, `401`, `403`, `503`.

### POST /api/v1/sources

Admin. Request (`SourceCreate`, unknown fields rejected):

| Field | Type | Constraints |
|---|---|---|
| `name` | string | `^[a-z0-9][a-z0-9._-]{1,62}$` (lower-case only; not normalised) |
| `kind` | enum | default `generic_http` |
| `description` | string | trimmed, at most 500 chars, default `""` |
| `allowed_apps` | array of string | at most 50, each lower-cased and matching `^[a-z0-9][a-z0-9._-]{0,63}$`, de-duplicated; empty list = no restriction |

```bash
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"shop-prod","kind":"webhook","description":"Demo shop","allowed_apps":["shop-web","shop-api"]}' \
  "$BASE/api/v1/sources"
```

Response `201` `SourceOut`:

```json
{
  "id": "665f3b1c9a3b4c5d6e7f8c03",
  "name": "shop-prod",
  "kind": "webhook",
  "description": "Demo shop",
  "status": "active",
  "allowed_apps": ["shop-web", "shop-api"],
  "created_by": "665f1c2e9a3b4c5d6e7f8a00",
  "created_at": "2026-12-01T09:05:00Z",
  "updated_at": "2026-12-01T09:05:00Z",
  "last_seen_at": null,
  "last_error_at": null,
  "last_error": null,
  "stats": {"batches": 0, "accepted": 0, "duplicates": 0, "rejected": 0, "failed": 0, "rate_limited": 0},
  "active_keys": 0
}
```

Statuses: `201`, `409` name already exists, `422`, `401`, `403`, `413`, `503`.

### GET /api/v1/sources/{source_id}

Analyst+. `SourceDetail`. `404` unknown/malformed id.

### PATCH /api/v1/sources/{source_id}

Admin. `SourceUpdate` (unknown fields rejected; all optional): `description` (<= 500), `status`
(`active|disabled`), `allowed_apps` (rules as above; replaces the list). An empty body is accepted
and returns the source unchanged. A disabled source's keys are rejected like bad keys (and the
reason is audited, not disclosed). Response `200` `SourceOut`. Statuses: `200`, `404`, `422`, `401`,
`403`, `413`, `503`.

### POST /api/v1/sources/{source_id}/keys

Admin. Issue an `ingest:write` key bound to the source. Request body is required:
`{"name": "<1-80 chars, ^[A-Za-z0-9 ._-]+$>"}` (`KeyCreateRequest`). Response `201` `ApiKeyCreated`
(with `source_id` set, `Cache-Control: no-store`). Statuses: `201`, `404`, `409` source disabled,
`422`, `401`, `403`, `413`, `503`.

### POST /api/v1/sources/{source_id}/keys/{key_id}/rotate

Admin. Issue a replacement key (same scopes, name `"<old name> rotated"`) and put the old key on a
grace period so the sender can switch without downtime. Body is required (`{}` is fine):

| Field | Type | Constraints |
|---|---|---|
| `grace_hours` | integer | 0 to 168, default 24; `0` expires the old key immediately |

Response `201` `ApiKeyCreated` for the **new** key; the old key now has `expires_at`. The expiry
only ever shortens an existing deadline. Statuses: `201`; `404` unknown source, or key not
belonging to that source; `409` source disabled, or the old key is already revoked or expired;
`422`; `401`, `403`, `413`, `503`. Idempotency fingerprints are per key, so events re-sent under the
new key are not recognised as duplicates of events stored under the old one.

---

## 8. Ingestion

### POST /api/v1/ingest/events

Ingest a batch of structured security events. Auth: `X-API-Key` with scope `ingest:write` (section
2.2). This is the only endpoint that accepts an API key. External senders should also read
[ecommerce-integration-contract.md](ecommerce-integration-contract.md).

**Request** (`IngestRequest`; unknown top-level fields rejected):

| Field | Type | Constraints |
|---|---|---|
| `events` | array of objects | at least 1; at most `SOC_INGEST_MAX_BATCH_SIZE` (default 500, configurable 1 to 5000) |

The body is also capped at `SOC_INGEST_MAX_BODY_BYTES` (default 1 MiB). **Each event** is validated
individually against `EventIn` (unknown fields rejected):

| Field | Required | Type / rule |
|---|---|---|
| `timestamp` | yes | ISO-8601 **with** timezone, converted to UTC; year >= 2000; at most 5 minutes in the future |
| `category` | yes | `authentication`, `network`, `web`, `process`, `file`, `system`, `other` |
| `action` | yes | `^[a-z0-9][a-z0-9._-]{0,63}$` after trimming and lower-casing |
| `outcome` | no | `success`, `failure`, `unknown` (default) |
| `severity` | yes | `info`, `low`, `medium`, `high`, `critical` |
| `description` | yes | 1 to 1000 chars; control characters replaced by spaces; not blank after cleaning |
| `source_ip` | yes | IPv4 or IPv6 literal, normalised, at most 45 chars |
| `destination_ip` | no | same |
| `source_app` | yes | `^[a-z0-9][a-z0-9._-]{0,63}$` after trimming and lower-casing; must be in the source's `allowed_apps` when that list is non-empty |
| `metadata` | no | object, max nesting 3, at most 50 entries in total (list items count), strings <= 1024 chars (control chars replaced), keys 1 to 64 chars not starting with `$`, containing `.` or control characters, integers within signed 64-bit, finite numbers |
| `raw` | no | string <= 8192 chars; tabs/newlines kept, other control characters dropped |
| `fingerprint` | no | `^[A-Za-z0-9._:-]{1,128}$`, the client's idempotency key |

**Processing order** (this is why some failures cost rate-limit budget and others do not):

1. Authenticate the key (`401`/`429` for bad keys).
2. Parse the body (`413` if over the byte limit; `422` if `events` is missing/empty or the
   envelope is malformed).
3. Batch size check: more than the maximum events is `413` ("A batch may contain at most N
   events."), nothing counted.
4. Rate limit: the key is charged **one hit per event in the batch** before validation
   (`429` with `Retry-After`; a rejected request is not charged). Invalid and duplicate events
   consume budget too.
5. Each event is validated on its own and checked against the source allow-list; invalid events
   are *rejected*, not fatal to the batch.
6. All valid events are inserted in one unordered bulk insert. A duplicate
   `(key, fingerprint)` is counted in `duplicates`; any other per-document failure is `failed`.
7. Source health counters are updated (best effort).

**Idempotency and dedup.** Uniqueness is a partial unique index on `(source key id, fingerprint)`:
a repeated fingerprint **from the same API key** is stored once and counted as a duplicate (the
first copy wins; changed content is not applied). Events **without** a fingerprint are always
stored, so a retry duplicates them. Fingerprints are not scoped to a source or application, and
a new key (rotation) starts a new namespace. Duplicates inside one batch are detected the same way.

**Response** (`IngestResult`):

| Field | Type | Meaning |
|---|---|---|
| `accepted` | integer | newly stored |
| `duplicates` | integer | already stored (fingerprint hit); counted as success |
| `rejected` | integer | invalid; fix the sender, resubmitting cannot succeed |
| `failed` | integer | valid but not stored (storage error); safe to resubmit |
| `errors` | array | `{index, errors: [{loc, msg}]}`, `index` is the position in the request; at most 100 entries; submitted values are never echoed |
| `errors_truncated` | boolean | more problems existed than are listed |

Allow-list violations are reported as `loc: ["source_app"]`, `msg: "source_app is not permitted
for this source"`; storage failures as `loc: []`, `msg: "not stored (storage error); safe to retry"`.

**Status codes** (the status is computed from the counts; `stored = accepted + duplicates`):

| Status | Condition | Body |
|---|---|---|
| `201` | every event stored or a duplicate (`rejected = 0`, `failed = 0`) | `IngestResult` |
| `207` | `stored > 0` and (`rejected > 0` or `failed > 0`): partial acceptance | `IngestResult` |
| `422` | `stored = 0`, `failed = 0`, `rejected > 0`: no event was valid; nothing stored | `IngestResult` |
| `503` | `stored = 0` and `failed > 0`: nothing could be stored; `Retry-After: 5` | `IngestResult` |
| `401` | missing, malformed, unknown, revoked, expired key, missing scope, disabled source | problem+json, `WWW-Authenticate: ApiKey` |
| `413` | body over the byte limit, or too many events | problem+json |
| `422` | `events` missing, empty or not a list, unknown top-level field, non-JSON body | problem+json |
| `429` | per-key event rate exceeded, or the IP made too many failed key attempts | problem+json, `Retry-After` |
| `503` | database not configured/unreachable before storing | problem+json |

```bash
curl -sS -X POST "$BASE/api/v1/ingest/events" \
  -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"events":[
        {"timestamp":"2026-12-01T10:15:00Z","category":"authentication","action":"login_failed",
         "outcome":"failure","severity":"low","description":"Failed login for demo user",
         "source_ip":"203.0.113.10","source_app":"shop-web",
         "metadata":{"username":"demo-user","reason":"bad_password"},
         "fingerprint":"shop-web:prod:login-failed:0001"},
        {"timestamp":"2026-12-01T10:15:01","category":"authentication","action":"login_failed",
         "severity":"low","description":"naive timestamp","source_ip":"203.0.113.10",
         "source_app":"shop-web"}
      ]}'
```

Response `207`:

```json
{
  "accepted": 1,
  "duplicates": 0,
  "rejected": 1,
  "failed": 0,
  "errors": [
    {"index": 1, "errors": [{"loc": ["timestamp"], "msg": "Value error, timestamp must include a timezone (e.g. 2026-11-29T10:00:00Z)"}]}
  ],
  "errors_truncated": false
}
```

Replaying the first event alone returns `201` with `"accepted": 0, "duplicates": 1`. Limitations:
no batch-level idempotency header, no per-event acknowledgement beyond these counts, and the rate
limiter is per process. A successful write publishes `events` and `dashboard` hints on the stream.

---

## 9. Events

Viewer+. Events are append-only; there is no update or delete (retention removes them after
`SOC_EVENT_RETENTION_DAYS`, default 30, counted from ingestion; `0` disables expiry).

`EventOut`: `id`, `timestamp`, `ingested_at`, `category`, `action`, `outcome`, `severity`,
`description`, `source_ip`, `destination_ip` (nullable), `source_app`, `metadata` (object).
`EventDetail` adds `raw` (nullable). Internal fields (severity rank, key and source ids,
fingerprint) are never returned.

### GET /api/v1/events

Search with filters and cursor pagination. Query parameters (unknown ones `422`):

| Parameter | Type / constraints |
|---|---|
| `severity` | repeatable enum, at most 5 |
| `min_severity` | enum; severity >= value |
| `category` | enum |
| `action` | `^[a-z0-9][a-z0-9._-]{0,63}$` |
| `outcome` | `success\|failure\|unknown` |
| `source_ip`, `destination_ip` | IP literal |
| `source_app` | `^[a-z0-9][a-z0-9._-]{0,63}$` |
| `method` | HTTP method, upper-cased, `^[A-Z][A-Z0-9_-]{0,31}$` |
| `status_code` | integer 100 to 599; exclusive with `status_class` |
| `status_class` | integer 1 to 5 (`4` = 400 to 499); exclusive with `status_code` |
| `path` | exact, 1 to 2048 chars, no control characters; exclusive with `path_prefix` |
| `path_prefix` | anchored prefix (a range, never a regex), 1 to 2048 chars |
| `host` | lower-cased, `^[a-z0-9._:\[\]-]{1,255}$` |
| `username` | exact `metadata.username`, 1 to 128 chars, no control characters |
| `from`, `to` | time range on `timestamp` (section 2.6) |
| `sort` | `-timestamp` (default) or `timestamp` |
| `limit`, `cursor` | section 2.5 |

Cross-field rules (all `422`): any of `method`, `status_code`, `status_class`, `path`,
`path_prefix`, `host` **or `username`** requires `from`, and the window (`from` to `to`, `to`
defaulting to now) must not exceed 7 days; all of those except `username` imply `category=web`
and a different explicit `category` is rejected; `from`/`to` need a timezone and `from < to`.

```bash
curl -sS -H "Authorization: Bearer $TOKEN" \
  "$BASE/api/v1/events?severity=high&severity=critical&from=2026-12-01T00:00:00Z&limit=2"
```

Response `200` (`EventPage`):

```json
{
  "items": [
    {
      "id": "665f4c2d9a3b4c5d6e7f8d04",
      "timestamp": "2026-12-01T10:15:00Z",
      "ingested_at": "2026-12-01T10:15:02Z",
      "category": "authentication",
      "action": "login_failed",
      "outcome": "failure",
      "severity": "high",
      "description": "Failed login for demo user",
      "source_ip": "203.0.113.10",
      "destination_ip": null,
      "source_app": "shop-web",
      "metadata": {"username": "demo-user", "reason": "bad_password"}
    }
  ],
  "next_cursor": "eyJ0IjoxNzk2MTIwMTAwMDAwLCJpIjoiNjY1ZjRjMmQ5YTNiNGM1ZDZlN2Y4ZDA0IiwiYSI6ZmFsc2V9"
}
```

Statuses: `200`, `422`, `401`, `503`.

### GET /api/v1/events/{event_id}

One event including `raw`. `404` for an unknown or malformed id, or an event already expired by
retention. Response `200` `EventDetail`.

---

## 10. Audit log

### GET /api/v1/audit

Admin only, read-only (no write method exists). Records are written by the application, never by
clients. Query (unknown parameters `422`; equality matching only; no free text):

| Parameter | Constraints |
|---|---|
| `actor_id` | 24 hex characters, or `system` |
| `action` | `^[a-z0-9_.]{1,64}$` (for example `auth.login.failure`); plain string so renamed actions stay filterable |
| `outcome` | `success`, `failure`, `denied` |
| `target_type` | `^[a-z0-9_.-]{1,32}$` |
| `target_id` | `^[A-Za-z0-9._:-]{1,64}$` |
| `ip` | IP literal |
| `request_id` | `^[A-Za-z0-9._-]{1,64}$` |
| `from`, `to` | time range on `ts` (section 2.6) |
| `sort` | `-ts` (default) or `ts` |
| `limit`, `cursor` | section 2.5 |

Response `200` (`AuditPage`); each item has exactly these fields:

```json
{
  "items": [
    {
      "id": "665f5d3e9a3b4c5d6e7f8e05",
      "ts": "2026-12-01T09:00:00Z",
      "actor_id": "665f1c2e9a3b4c5d6e7f8a00",
      "actor_role": "admin",
      "action": "apikey.create",
      "outcome": "success",
      "target_type": "api_key",
      "target_id": "665f2a0b9a3b4c5d6e7f8b02",
      "ip": "198.51.100.7",
      "request_id": "3f2a9c1e5b7d4e8a9c0b1d2e3f4a5b6c",
      "details": {"name": "lab-forwarder", "scopes": ["ingest:write"], "source_id": null}
    }
  ],
  "next_cursor": null
}
```

`details` is sanitised on write and again on read: keys containing `password`, `secret`, `token`,
`key`, `hash` or `authorization` are removed at every depth, strings and nesting are bounded.
`actor_id` is `"system"` for non-user actors. A query **without** `cursor` is itself recorded as
`audit.read` (filters used and number of rows returned, never the rows); follow-up pages are not.
Statuses: `200`, `422`, `401`, `403` (itself audited as `authz.denied`), `503`.

---

## 11. Detection rules and runs

Rule keys are fixed by the code (they are listed by `GET /rules`; the rule catalogue and
thresholds are described in [detection-rules.md](detection-rules.md) and [mitre-attack.md](mitre-attack.md)).
Rules read events; nothing here acts on the monitored environment.

`RuleOut`: `key`, `name`, `description`, `enabled`, `params`, `default_params`, `params_schema`
(JSON Schema of `params`, informational), `lookback_seconds`, `mitre` (list of `{tactic_id, tactic,
technique_id, technique, explanation}`), `mitre_unmapped_reason`, `attack_version`, `updated_at`,
`updated_by`.

### GET /api/v1/rules

Viewer+. `{"items": [RuleOut, ...]}`, not paginated. Statuses: `200`, `401`, `503`.

### GET /api/v1/rules/{key}

Viewer+. One `RuleOut`. `404` for an unknown key (keys match `^[a-z0-9][a-z0-9._]{0,63}$`).

### PATCH /api/v1/rules/{key}

Admin. Request (`RuleUpdate`, unknown fields rejected):

| Field | Type | Notes |
|---|---|---|
| `enabled` | boolean | optional |
| `params` | object | optional; merged into the current params and validated against that rule's bounded model |

At least one of the two is required. Response `200` `RuleOut`. Statuses: `200`; `404` unknown key;
`422` nothing to update ("Nothing to update: provide 'enabled' and/or 'params'."), unknown param
name or out-of-bounds value ("Invalid params: ..." with locations and messages only);
`401`, `403`, `413`, `503`. Audited as `rule.enable`, `rule.disable` and/or `rule.params_update`.

```bash
curl -sS -X PATCH -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"enabled": false}' "$BASE/api/v1/rules/web.server_errors"
```

### POST /api/v1/detection/run

Admin. Evaluate all enabled rules now and record alerts. No body. Takes no action beyond writing
alerts.

**Run semantics.** One evaluation at a time per API process: the endpoint checks a process-local
lock and returns `409` "A detection run is already in progress." if a scheduled run
(`SOC_DETECTION_INTERVAL_SECONDS`, default 0 = off) or another request holds it; it never queues.
The lock is not shared between processes. The run is synchronous: the response arrives when it
finishes. Alerts are deduplicated by fingerprint (rule + entity + window bucket), so re-running is
safe; alerts an analyst closed are *suppressed*, not re-raised. Both outcomes are audited as
`detection.run`: `success`, or `failure` when `rule_errors` or `detection_errors` is non-zero (the
counts of what was persisted stay in the record); an exception is audited as `failure` and
returned as `500`.

Response `200` (`RunSummary`, counts are for the run):

```json
{
  "rules_evaluated": 21,
  "rule_errors": 0,
  "rules_skipped_incomplete_history": 0,
  "detection_errors": 0,
  "events_evaluated": 1842,
  "events_skipped_malformed": 0,
  "scans_truncated": 0,
  "detections": 3,
  "alerts_created": 2,
  "alerts_updated": 1,
  "alerts_unchanged": 0,
  "alerts_suppressed": 0,
  "rules_skipped": [
    {"rule_key": "auth.impossible_travel", "reason": "geoip_unavailable", "span_seconds": null, "event_limit": null}
  ],
  "late_events_evaluated": 0
}
```

`rules_skipped[].reason` is `scan_truncated`, `entity_cap_exceeded` or `geoip_unavailable`
(geo rules without a configured GeoIP database). Statuses: `200`, `409`, `401`, `403`, `500`,
`503`. A successful run publishes `alerts` and `dashboard` hints on the stream.

---

## 12. Alerts

Reads are viewer+, every change is analyst+. Changes are validated against the alert status
machine, recorded in the alert's history and audited; nothing changes what the detection engine
recorded (evidence, fingerprint, counts) and nothing acts outside SOC-Lite.

**Status machine** (`AlertStatus`: `new`, `acknowledged`, `in_progress`, `resolved`,
`false_positive`):

| From | Allowed targets |
|---|---|
| `new` | `acknowledged`, `in_progress`, `resolved`, `false_positive` |
| `acknowledged` | `in_progress`, `resolved`, `false_positive` |
| `in_progress` | `resolved`, `false_positive` |
| `resolved`, `false_positive` (closed) | `in_progress` via `/reopen` only |

Any other move is `409` with the allowed targets in `detail`. A closed alert cannot be changed or
reassigned (`409`), only reopened.

`AlertOut`: `id`, `source` (`rule|ml`), `rule_key`, `rule_name`, `title`, `description`,
`severity`, `severity_reason`, `status`, `first_seen`, `last_seen`, `count`, `entities`
(`{ips, users}`), `mitre` (list), `mitre_unmapped_reason`, `evidence_event_ids`, `created_at`,
`updated_at`, `assignee` (`{id, username}` or null), `acknowledged_at`, `acknowledged_by`,
`resolution` (`{reason, note, resolved_by, resolved_at}` or null), `incident` (`{id, reference}`
or null). `AlertDetail` adds `window_seconds`, `rule_params`, `details`, `ml` (ML alerts only,
section 13) and `evidence` (`[EventOut]`: the linked events that still exist, no `raw`).

### GET /api/v1/alerts

Viewer+. Query (unknown `422`): `severity` (repeatable, at most 5), `min_severity`, `status`
(repeatable, at most 5), `rule_key` (`^[a-z0-9][a-z0-9._]{0,63}$`; ML alerts use `ml.anomaly`),
`technique_id` (`^T\d{4}(\.\d{3})?$`), `ip` (matches `entities.ips`), `assignee` (24-hex user id or
`unassigned`), `from`/`to` on `created_at`, `sort` (`-created_at` default or `created_at`), `limit`,
`cursor`. Response `200` `{items: [AlertOut], next_cursor}`. Statuses: `200`, `422`, `401`, `503`.

```bash
curl -sS -H "Authorization: Bearer $TOKEN" \
  "$BASE/api/v1/alerts?status=new&min_severity=high&assignee=unassigned&limit=20"
```

### GET /api/v1/alerts/{alert_id}

Viewer+. `AlertDetail`; example with every required field (arrays shortened, values synthetic):

```json
{
  "id": "665f6e4f9a3b4c5d6e7f8f06",
  "source": "rule",
  "rule_key": "auth.brute_force",
  "rule_name": "Brute force",
  "title": "Brute force from 203.0.113.10",
  "description": "25 failed sign-ins from 203.0.113.10 within 300 seconds.",
  "severity": "high",
  "severity_reason": "25 failed sign-ins met the high tier (>= 20)",
  "status": "new",
  "first_seen": "2026-12-11T10:00:05Z",
  "last_seen": "2026-12-11T10:03:41Z",
  "count": 25,
  "entities": {"ips": ["203.0.113.10"], "users": ["demo-user"]},
  "mitre": [
    {
      "tactic_id": "TA0006",
      "tactic": "Credential Access",
      "technique_id": "T1110",
      "technique": "Brute Force",
      "explanation": "A high rate of failed authentications from one source is consistent with systematic guessing of credentials."
    }
  ],
  "evidence_event_ids": ["665f4c2d9a3b4c5d6e7f8d04"],
  "created_at": "2026-12-11T10:03:42Z",
  "updated_at": "2026-12-11T10:03:42Z",
  "assignee": null,
  "incident": null,
  "window_seconds": 300,
  "rule_params": {},
  "details": {},
  "ml": null,
  "evidence": []
}
```

`404` unknown or malformed id.

### POST /api/v1/alerts/{alert_id}/acknowledge

Analyst+. No body. `new` to `acknowledged`; records who and when. Response `200` `AlertDetail`.
`409` if the alert is not `new` (including already acknowledged, or closed). Audited as
`alert.acknowledge`.

### POST /api/v1/alerts/{alert_id}/status

Analyst+. Request (`StatusChange`, unknown fields rejected):

| Field | Type | Rule |
|---|---|---|
| `status` | enum | target status |
| `resolution` | enum | required when `status` is `resolved` or `false_positive`, forbidden otherwise: `remediated`, `benign_activity`, `duplicate`, `accepted_risk`, `rule_tuning_needed`, `test_activity`, `other` |
| `note` | string | optional, 1 to 2000 chars (trimmed); required when `resolution` is `other` |

Response `200` `AlertDetail`. Statuses: `200`; `404`; `409` invalid transition, alert closed, or
changed concurrently ("The alert was changed by someone else. Reload and retry."); `422`
(resolution/note rules); `401`, `403`, `413`, `503`.

```bash
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"status":"resolved","resolution":"benign_activity","note":"Load test from the QA network"}' \
  "$BASE/api/v1/alerts/665f6e4f9a3b4c5d6e7f8f06/status"
```

### POST /api/v1/alerts/{alert_id}/reopen

Analyst+. Body `{"reason": "<1-2000 chars>"}` (required). Closed to `in_progress`; the earlier
resolution stays in the history and the live `resolution` is cleared. `409` if the alert is not
closed. Response `200` `AlertDetail`.

### PUT /api/v1/alerts/{alert_id}/assignee

Analyst+. Body `{"assignee_id": "<24-hex user id>" | null}`; `null` unassigns. The assignee must be
an active analyst or admin (`422` otherwise). Repeating the current assignment is a no-op `200`.
`409` if the alert is closed or the assignee changed between read and write. Response `200`
`AlertDetail`.

### POST /api/v1/alerts/{alert_id}/notes

Analyst+. Body `{"text": "<1-4000 chars>"}` (control characters other than newline/tab removed).
Response `201` `ActivityOut`; works on closed alerts. `404`, `422`.

```json
{
  "id": "665f7f509a3b4c5d6e7f9007",
  "kind": "note",
  "actor_id": "665f1c2e9a3b4c5d6e7f8a01",
  "actor_username": "alice.analyst",
  "ts": "2026-12-01T11:00:00Z",
  "text": "Source IP belongs to the QA network.",
  "data": {}
}
```

`kind` values: `note`, `acknowledged`, `assigned`, `unassigned`, `status_changed`, `reopened`,
`created`, `updated`, `alert_linked`, `alert_unlinked`, `incident_linked`, `incident_unlinked`,
`response_requested`, `response_approved`, `response_rejected`, `response_cancelled`,
`response_finished`.

### GET /api/v1/alerts/{alert_id}/history

Viewer+. Notes and actions, newest first, `limit` (1 to 200, default 50) and `cursor` only.
Response `200` `{items: [ActivityOut], next_cursor}`. `404`, `422`.

---

## 13. Machine learning

ML is advisory: nothing here blocks or changes users, IPs or ingestion, and there is deliberately
**no** endpoint to upload, train, select or delete a model (operator CLI `python -m app.cli
ml-train`; see [ml-anomaly-detection.md](ml-anomaly-detection.md)).

### GET /api/v1/ml/status

Viewer+. Response `200` (`MlStatus`): `enabled`, `running`, `advisory_only` (always `true`),
`model` (`{version, created_at, threshold, window_seconds, training_data_kind, training_windows,
evaluation}` or `null`; hashes and file paths are never returned), `last_run` (`RunSummaryOut` or
`null`: `status` of `ok|no_model|model_error|timeout|error|disabled`, `started_at`, `finished_at`,
`model_version`, `events_scanned`, `events_malformed`, `windows_scored`,
`windows_skipped_few_events`, `windows_truncated`, `anomalies`, `alerts_created`, `alerts_updated`,
`alerts_unchanged`, `alerts_suppressed`, `alerts_capped`, `persist_errors`), `feedback`
(`{total, true_positive, false_positive, unsure, precision, minimum_judged_for_precision,
note}`; `precision` is `null` until 20 alerts are judged) and `notice` (text).

### POST /api/v1/ml/run

Admin. No body. Starts a scoring run **in the background** and returns at once:

```json
{"status": "started"}
```

Status `202`. `409` if `SOC_ML_ENABLED` is off ("ML scoring is disabled ...") or a run is already
in progress; `401`, `403`, `503`. Audited as `ml.run`. The outcome appears later in `last_run` of
`/ml/status` and ML alerts appear in `/alerts` (they publish `alerts`/`dashboard` hints).

### PUT /api/v1/alerts/{alert_id}/ml-feedback

Analyst+. Record your verdict on an ML alert. Body (`MlFeedbackIn`, unknown fields rejected):

| Field | Type | Constraints |
|---|---|---|
| `verdict` | enum | `true_positive`, `false_positive`, `unsure` |
| `note` | string | optional, 1 to 1000 chars after trimming; control characters replaced |

One verdict per analyst per alert; resubmitting replaces it. Response `200`:

```json
{
  "alert_id": "665f6e4f9a3b4c5d6e7f8f06",
  "verdict": "false_positive",
  "note": "Known backup job",
  "by": "alice.analyst",
  "updated_at": "2026-12-01T11:10:00Z"
}
```

Statuses: `200`; `404` unknown alert; `409` the alert was not raised by the ML detector; `422`;
`401`, `403`, `413`, `503`. Audited as `alert.ml_feedback` (verdict only, never the note). It does
not change the alert or the model.

`AlertDetail.ml` for ML alerts: `model_version`, `anomaly_score`, `threshold`, `training_data_kind`,
`window_start`, `window_end`, `contributions` (`[{feature, label, value, baseline, z, direction}]`),
`explanation`, `explanation_note`.

---

## 14. Incidents

An incident groups alerts into one investigation. Reads are viewer+, changes analyst+. An alert can
belong to at most one incident; closing an incident never modifies its alerts. Incident writes also
publish `incidents`, `alerts` and `dashboard` hints.

**Status machine** (`IncidentStatus`: `open`, `investigating`, `contained`, `resolved`, `closed`):

| From | Allowed targets |
|---|---|
| `open` | `investigating`, `contained`, `resolved` |
| `investigating` | `contained`, `resolved` |
| `contained` | `investigating`, `resolved` |
| `resolved` | `closed`, `investigating` (reopen) |
| `closed` | `investigating` (reopen, **admin only**) |

`IncidentOut`: `id`, `reference` (`INC-0001` style), `title`, `description`, `severity`, `priority`
(`p1` to `p4`), `status`, `assignee`, `alert_count` (true count), `created_by`, `created_at`,
`updated_at`, `resolved_at`, `closed_at`, `resolution` (`{type, summary, root_cause, resolved_by,
resolved_at}`), `closure` (`{note, closed_by, closed_at}`), `origin` (`manual|auto`), `entities`
(`{ips, users}`), `first_alert_at`, `last_alert_at`, `related_reference`. `IncidentDetail` adds
`alerts` (`[AlertOut]`, oldest first, at most 500) and `correlation` (per alert `{alert_id, method,
role, matched, signals: [{type, value}], gap_seconds, linked_at}`, empty signals for manual links).

### GET /api/v1/incidents

Viewer+. Query (unknown `422`): `status` (repeatable, at most 5), `severity` (repeatable, at most
5), `priority` (repeatable, at most 4), `assignee` (24-hex id or `unassigned`), `origin`
(`auto|manual`), `from`/`to` on `created_at`, `sort` (`-created_at` default or `created_at`),
`limit`, `cursor`. Response `200` `{items: [IncidentOut], next_cursor}`.

### POST /api/v1/incidents

Analyst+. Request (`IncidentCreate`, unknown fields rejected):

| Field | Type | Constraints |
|---|---|---|
| `title` | string | trimmed, 3 to 200 chars |
| `description` | string | trimmed, at most 4000, default `""` |
| `severity` | enum | optional; default the highest severity among the alerts |
| `priority` | enum | optional; default derived from severity |
| `alert_ids` | array of 24-hex ids | default `[]`, at most 50, no duplicates |

All-or-nothing: if any step fails, no incident, link or history entry is left behind. Response `201`
`IncidentDetail`. Statuses: `201`; `409` any alert already belongs to an incident ("An alert can be
linked to only one incident."); `422` malformed body, duplicate ids, or an alert that does not
exist ("One or more alerts do not exist."); `401`, `403`, `413`, `503`.

```bash
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"title":"Brute force against demo-user","alert_ids":["665f6e4f9a3b4c5d6e7f8f06"]}' \
  "$BASE/api/v1/incidents"
```

### POST /api/v1/incidents/correlate

Admin. Group related alerts into incidents now (works whether or not scheduled grouping,
`SOC_INCIDENT_CORRELATION_ENABLED`, is on). No body. Writes incident records only. Like detection
runs it is serialised per process: `409` "A correlation run is already in progress." Audited as
`incident.correlate` (failure if `errors > 0`). Response `200` (`CorrelationSummary`):

```json
{
  "alerts_considered": 14,
  "alerts_truncated": false,
  "incidents_created": 1,
  "alerts_attached": 3,
  "incidents_reopened": 0,
  "conflicts": 0,
  "errors": 0,
  "left_ungrouped": 11
}
```

Statuses: `200`, `409`, `401`, `403`, `503`.

### GET /api/v1/incidents/{incident_id}

Viewer+. `IncidentDetail`. `404` unknown or malformed id.

### PATCH /api/v1/incidents/{incident_id}

Analyst+. Body (`IncidentUpdate`): any of `title` (3 to 200), `description` (<= 4000), `severity`,
`priority`; at least one non-null (`422` otherwise). `409` if the incident is closed ("A closed
incident cannot be edited.") or another request changed one of the same fields meanwhile (edits to
other fields do not conflict). Response `200` `IncidentDetail`.

### PUT /api/v1/incidents/{incident_id}/assignee

Analyst+. Body `{"assignee_id": "<user id>" | null}`. Same rules as for alerts (assignee must be an
active analyst or admin: `422`; `409` closed or concurrent reassignment). Response `200`
`IncidentDetail`.

### POST /api/v1/incidents/{incident_id}/status

Analyst+ (admin to move a closed incident). Body (`IncidentStatusChange`):

| Field | Type | Rule |
|---|---|---|
| `status` | enum | target |
| `resolution` | object | required when (and only when) `status` is `resolved`: `{type (remediated, false_alarm, benign, risk_accepted, other), summary (10 to 4000 chars), root_cause? (<= 2000)}` |
| `note` | string | 1 to 2000 chars; required when `status` is `closed`; also required when leaving `resolved` or `closed` (the reopen reason) |

Order of checks: body schema (`422`), then a **non-admin on a closed incident gets `403`** (audited
as `authz.denied`) regardless of target or note, then the transition (`409`), then the reopen note
(`422`). `404` unknown id. Response `200` `IncidentDetail`. Concurrent change: `409` "The incident
was changed by someone else. Reload and retry."

### POST /api/v1/incidents/{incident_id}/alerts

Analyst+. Body `{"alert_ids": [<1 to 50 unique 24-hex ids>]}`. All-or-nothing. `409` if the incident
is closed, any alert is already linked elsewhere, or the incident would exceed 500 alerts; `422` if
an alert does not exist. Response `200` `IncidentDetail`.

### DELETE /api/v1/incidents/{incident_id}/alerts/{alert_id}

Analyst+. Unlink; the alert itself is untouched (an automatically linked alert is excluded from
future auto-grouping into this incident). `404` if the incident or the link does not exist; `409`
if the incident is closed. Response `200` `IncidentDetail` (note: not `204`).

### POST /api/v1/incidents/{incident_id}/notes

Analyst+. Body `{"text": "<1-4000 chars>"}`. Response `201` `ActivityOut`. `409` if the incident is
closed ("A closed incident cannot take new notes."). If the incident closes while the request is in
flight the note is undone and the request fails with `409`.

### GET /api/v1/incidents/{incident_id}/timeline

Viewer+. Notes and history, newest first; `limit`, `cursor`. Response `200` `{items: [ActivityOut],
next_cursor}`.

---

## 15. Response (simulated)

[ADR-0019](adr/0019-simulated-response-playbooks.md) and [response-playbooks.md](response-playbooks.md).
**Every action is a simulation.** Each execution carries `simulated: true`,
`real_world_effect: "none"` and a `notice`; no code path exists that changes a firewall, account or
endpoint or sends a message. Reads are viewer+; requesting, running and (own) cancelling are
analyst+; approving, rejecting and managing playbooks are admin.

Execution statuses: `pending_approval`, `approved`, `rejected`, `running`, `completed`,
`partially_completed`, `failed`, `cancelled`. Step statuses: `pending`, `running`, `completed`,
`failed`, `skipped`, `cancelled`. Action types: `block_ip`, `disable_account`, `isolate_endpoint`,
`collect_evidence`, `notify_analyst` (`GET /response/actions` is the source of truth).

### GET /api/v1/response/actions

Viewer+. `{"items": [{type, label, description, impactful, simulated: true, params_schema}],
"notice": "..."}`. Not paginated.

### GET /api/v1/response/playbooks

Viewer+. Query (unknown `422`): `enabled` (boolean), `applicable_to` (24-hex incident id: only
playbooks matching its severity and status; `404` if the incident does not exist). Response `200`
`{"items": [PlaybookOut]}` (name order, not paginated).

### POST /api/v1/response/playbooks

Admin. Body (`PlaybookCreate`, unknown fields rejected):

| Field | Type | Constraints |
|---|---|---|
| `name` | string | trimmed, 3 to 80 chars, unique |
| `description` | string | <= 1000, default `""` |
| `enabled` | boolean | default `true` |
| `severities` | array of severity | 1 to 5, no repeats |
| `incident_statuses` | array | default `open, investigating, contained`; only those three allowed, no repeats |
| `requires_approval` | boolean | default `true`; cannot be `false` if any step is impactful |
| `steps` | array of `StepDef` | 1 to 20 |

`StepDef`: `id` (`^[a-z][a-z0-9_]{0,31}$`, unique), `action` (action type), `params` (validated and
normalised for the action), `depends_on` (at most 5 earlier step ids, no repeats; forward
references and cycles are impossible), `condition` (optional `{type: has_ips|has_users|
severity_at_least, value?}`; `value` is a severity and is required for `severity_at_least` only).

Response `201` `PlaybookOut` (the body plus `id`, `version`, `definition_hash`, `created_by`,
`created_at`, `updated_by`, `updated_at`). Statuses: `201`, `409` duplicate name, `422` any invalid
definition, `401`, `403`, `413`, `503`.

```bash
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"Notify on high severity","severities":["high","critical"],
       "steps":[{"id":"notify","action":"notify_analyst","params":{}}]}' \
  "$BASE/api/v1/response/playbooks"
```

(The `params` accepted depend on the action; read `params_schema` from `/response/actions`.)

### GET /api/v1/response/playbooks/{playbook_id}

Viewer+. `PlaybookOut`. `404`.

### PATCH /api/v1/response/playbooks/{playbook_id}

Admin. Body (`PlaybookUpdate`): `expected_version` (integer >= 1, **required**) plus at least one of
`name`, `description`, `enabled`, `severities`, `incident_statuses`, `requires_approval`, `steps`
(same rules; explicit `null` is `422`). `409` if the version moved ("This playbook was changed by
someone else. Reload it ...") or the name is taken. Past executions keep the definition they
started with. Response `200` `PlaybookOut`.

### GET /api/v1/response/executions

Viewer+. Query (unknown `422`): `incident_id`, `playbook_id` (24-hex ids), `status` (repeatable, at
most 8), `limit`, `cursor`. Newest first. Response `200` `{items: [ExecutionOut], next_cursor}`.

`ExecutionOut`: `id`, `reference`, `incident` (`{id, reference}`), `playbook` (`{id, name, version,
definition_hash}`), `status`, `requested_by`, `requested_at`, `note`, `approval` (`{required,
decision, decided_by, decided_at, note}`), `started_at`, `finished_at`, `cancel_requested`,
`cancelled_by`, `steps` (each `{id, action, label, status, depends_on, condition, started_at,
finished_at, skipped_reason, error, result}`), `summary` (`{total, completed, failed, skipped,
cancelled}`), `simulated`, `real_world_effect`, `notice`. `ExecutionDetail` adds `playbook_snapshot`.

### POST /api/v1/response/incidents/{incident_id}/executions

Analyst+. Request a simulated run. Body `{"playbook_id": "<24-hex>", "note"?: "<1-500 chars>"}`.
Response `201` `ExecutionDetail` (status `pending_approval`, or `approved` if the playbook does not
require approval). `404` unknown incident or playbook. `409` playbook disabled, incident not
open/investigating/contained, playbook does not apply to the incident's severity/status, an active
execution of this playbook already exists for the incident, or too many executions are active
(`SOC_RESPONSE_MAX_ACTIVE_EXECUTIONS`, default 200). `422` body.

### GET /api/v1/response/executions/{execution_id}

Viewer+. `ExecutionDetail`. `404`.

### POST /api/v1/response/executions/{execution_id}/approve

Admin. Body `{"note"?: "<1-500>"}` (the body is required, `{}` is fine). `403` (audited) if you
requested it yourself, unless `SOC_RESPONSE_ALLOW_SELF_APPROVAL` is true (then recorded as a
self-approval). `409` if the execution is not `pending_approval`, the incident is no longer open,
or it was changed concurrently. Response `200` `ExecutionDetail`.

### POST /api/v1/response/executions/{execution_id}/reject

Admin. Body `{"note": "<1-500 chars>"}` (required: a rejection must say why). `409` if not
`pending_approval`. Response `200` `ExecutionDetail`.

### POST /api/v1/response/executions/{execution_id}/cancel

Analyst+, but only the requester or an admin (`403`, audited, otherwise). Body `{"note"?: "..."}`
(required body, `{}` is fine). Before running: immediate. While `running`: sets `cancel_requested`
and the run stops before its next step. `409` if the execution is already finished or changed
concurrently. Response `200` `ExecutionDetail`.

### POST /api/v1/response/executions/{execution_id}/run

Analyst+. No body. Runs an `approved` execution **synchronously** and returns the finished
`ExecutionDetail` (`completed`, `partially_completed` or `failed`). `409` for any other state
(including already `running`), if the incident is no longer open, or if another request started it
first. Simulation only.

---

## 16. Dashboard

Viewer+, read-only aggregates over a fixed trailing 24-hour window; no range parameters. A metric
the data cannot support is reported unavailable (`available: false` with a `reason`), never
estimated.

### GET /api/v1/dashboard/summary

Response `200` (`DashboardSummary`); the window keys are `from`/`to`:

```json
{
  "window": {"from": "2026-11-30T10:00:00Z", "to": "2026-12-01T10:00:00Z"},
  "generated_at": "2026-12-01T10:00:01Z",
  "events_per_minute": {"value": 12.4, "previous": 10.1},
  "events_total": {"value": 17856, "previous": 14544},
  "open_alerts": {"value": 7, "previous": null},
  "critical_alerts": {"value": 1, "previous": 0},
  "open_incidents": {"value": 2, "previous": null},
  "mttr_minutes": {"available": false, "value": null, "previous": null, "sample_size": 0,
                   "reason": "No incidents were resolved in the last 24 hours."},
  "alerts_by_severity": {"critical": 1, "high": 3, "medium": 2, "low": 1, "info": 0}
}
```

`previous` is the same measure over the prior 24 h, or `null` where history is not stored
(snapshots such as open alerts).

### GET /api/v1/dashboard/timeseries

Query: `metric` (**required**): `events` or `alerts` (unknown parameters and other values `422`).
Returns 24 zero-filled hourly buckets. `events`: `{"metric":"events","interval":"hour","points":
[{"ts","value"}]}`; `alerts`: points `{ts, critical, high, medium, low, info}`.

### GET /api/v1/dashboard/top

Query: `field` (**required**): `source_ip` or `user` (the `user` field is `metadata.username`;
events without it are not counted), `limit` (1 to 20, default 5). Response `200`
`{"field": "source_ip", "items": [{"key": "203.0.113.10", "count": 412}]}` by event count.

---

## 17. Realtime stream (SSE)

### GET /api/v1/stream

Viewer+. Server-Sent Events (`text/event-stream`) carrying **invalidation hints, never data**: the
client refetches through the normal REST endpoints, so RBAC stays in one place. Authenticated with
the normal bearer header (use `fetch` streaming; the browser `EventSource` API cannot send headers
and no credential is ever put in a URL).

Response headers: `Cache-Control: no-store`, `X-Accel-Buffering: no` (nginx must not buffer it),
`Connection: keep-alive`.

Frames:

```text
event: ready
data: {"heartbeat_seconds":20}

event: invalidate
data: {"topics":["alerts","dashboard"]}

: keepalive

event: reauth
data: {"reason":"token_expired"}
```

- `ready`: sent first; `heartbeat_seconds` is `SOC_SSE_HEARTBEAT_SECONDS` (default 20).
- `invalidate`: `topics` is a sorted subset of `events`, `alerts`, `incidents`, `dashboard`. Bursts
  coalesce: a slow client gets one pending notification, never a backlog.
- `: keepalive`: a comment line when nothing happened for one heartbeat.
- `reauth`: the stream then ends. `reason` is `token_expired` (the stream is bounded by the access
  token's own expiry) or `session_changed` (logout, refresh-token reuse, deactivation, demotion
  below viewer, or a password change; the user is re-checked on every heartbeat). The client should
  refresh its token and reconnect; if the refresh returns `401` it must sign in again.

What publishes: successful (status < 400) `POST/PUT/PATCH/DELETE` requests under `/ingest`
(`events`, `dashboard`), `/alerts` including ML feedback (`alerts`, `incidents`, `dashboard`),
`/detection` (`alerts`, `dashboard`) and `/incidents` (`incidents`, `alerts`, `dashboard`); plus
scheduled detection, correlation and ML runs. Other writes (users, sources, rules, response,
`/ml/run`) do not publish.

Capacity: `SOC_SSE_MAX_SUBSCRIBERS` (default 200) in total and `SOC_SSE_MAX_PER_USER` (default 5)
per user; beyond that `503` "Too many live connections. Try again shortly." Statuses: `200`, `401`,
`503`. The hub is in process memory (single process; hints are not delivered across workers).

```bash
curl -sS -N -H "Authorization: Bearer $TOKEN" "$BASE/api/v1/stream"
```

---

## 18. Limitations

- Single-process state: rate limiters, the detection/correlation locks and the SSE hub are in
  memory and not shared between workers (see [architecture.md](architecture.md) and
  [security.md](security.md)).
- Lists are not searchable by free text and carry no total counts; most are keyset-paginated, a few
  small ones return everything.
- No ETag, conditional requests, bulk endpoints, webhooks back to senders, batch idempotency header
  or API versions other than `v1`.
- OpenAPI lists only a subset of the real status codes; use this reference for error behaviour.
- All "response" features are simulations with no real-world effect.
