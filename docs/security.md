# Security

What SOC-Lite does to protect itself and its data, what it deliberately does not do, and where the limits are.
Every control below was checked against the source (paths given) or against the Compose and nginx files; anything
that could not be verified from the repository is marked as such. Variable names, defaults and ranges are in
[configuration.md](configuration.md); the alert and incident workflow is in
[alerts-and-incidents.md](alerts-and-incidents.md); the architecture is in [architecture.md](architecture.md).

> **Status.** Implemented and tested for a local, single-host deployment. **This is not a statement of production
> readiness.** There is no TLS or HSTS configuration in the shipped stack (nginx listens on plain HTTP on
> `127.0.0.1`), no distributed locking, and no external security review. A focused internal hardening review was done
> on Day 18 ([day18-hardening-report.md](day18-hardening-report.md)).

SOC-Lite is a security tool, so it holds itself to the controls it would expect of the systems it monitors.

## 1. Safety boundary: simulated response only

All response actions are **simulated**. SOC-Lite never:

- executes shell commands or calls OS or network APIs as a response action,
- modifies real firewalls, routers, cloud security groups or DNS,
- disables, locks or modifies real user accounts in any external directory.

Response actions write records to SOC-Lite's own collections only. This is enforced by an allow-listed action
catalog with no "run command" or external-integration type, `simulated: true` set server-side, and a static test
(`backend/tests/unit/test_no_command_execution.py`) asserting that these packages import no subprocess, socket or
HTTP-client modules and call no `eval`, `exec` or process-spawning functions: `ingestion`, `events`, `api_keys`,
`detection`, `geoip`, `incidents`, `response`, `ml`. Alert and incident workflow actions (acknowledge, resolve,
"contained", close) are also only database records. See [ADR-0003](adr/0003-simulated-response-only.md).

## 2. Implementation status

| Control | Status |
|---|---|
| Argon2id password hashing (`pwdlib`), 12 to 128 character policy with a small bundled deny-list, constant-work login | implemented (`core/security.py`) |
| Access JWT: 15 min default, claims `sub`, `role`, `exp`, `iat`, `jti`, `iss`, `aud` all required, HS256 pinned on decode, secret of at least 32 characters (required in production) | implemented |
| Refresh-token rotation with reuse detection and logout; `HttpOnly`, `SameSite=Strict` cookie scoped to `/api/v1/auth`; CSRF guard on refresh and logout | implemented ([ADR-0011](adr/0011-refresh-token-implementation.md)) |
| Login throttle per client IP (in memory) and account lockout (5 failures, 15 minutes) | implemented (`slowapi` is not used) |
| RBAC `viewer` < `analyst` < `admin` through `require_role`; role and active flag re-read from the database on every request | implemented |
| Route scan: every non-public route answers `401` to anonymous requests | implemented (behavioural test) |
| API keys for ingestion: SHA-256 at rest, shown once, scoped (`ingest:write`), revocable, rotatable with a grace period, optionally bound to a source with an `allowed_apps` allow-list, failed-attempt throttle | implemented |
| Body limits: 1 MiB on ingestion, 64 KiB elsewhere (declared and streamed), 500-event batches, per-key event rate limit | implemented |
| NoSQL injection: typed inputs, `$`-prefixed or dotted metadata keys rejected, allow-listed filters and sorts, strict cursors | implemented |
| Audit trail (append-only) for authentication, authorization denials, users, API keys, sources, rules, detection runs, alerts, incidents, ML and response; admin-only read API | implemented ([ADR-0016](adr/0016-operator-visibility.md)) |
| `tokens_valid_from` invalidates access tokens when credentials or active state change | implemented |
| MongoDB: authentication enabled, internal network only, application user with `readWrite` on one database | implemented (`docker-compose.yml`, `docker/mongo/create-app-user.js`) |
| Detection engine: pure rules over normalized events, bounded parameters, admin-only rule changes (audited), no remediation | implemented ([ADR-0009](adr/0009-day6-detection-engine.md)) |
| Alert workflow and incident management: role on every route, validated state machines applied with compare-and-set, notes stored and rendered as text, audit for every change | implemented ([ADR-0010](adr/0010-day7-alert-and-incident-management.md)); details in [alerts-and-incidents.md](alerts-and-incidents.md) |
| Frontend: access token in memory only (no web storage), cleared with the query cache on sign-out or `401`; a reload restores the session from the refresh cookie | implemented |
| nginx security headers (CSP, `nosniff`, `Referrer-Policy`, `X-Frame-Options`, `Permissions-Policy`) on every route including `/api/`; `Cache-Control: no-store` on API responses | implemented (`frontend/nginx/`); **no HSTS and no TLS** |
| Container hardening: backend and frontend non-root with a read-only root filesystem; MongoDB's root filesystem is writable and it starts as root and drops to `mongodb`, keeping five capabilities (`CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE`, `FOWNER`); all three drop other capabilities, set `no-new-privileges`, have health checks and sit on internal networks | implemented, see section 8 |
| ML model integrity: SHA-256 against a database manifest before unpickling, failures audited | implemented (section 12) |
| Realtime: SSE with bearer-header authentication, ends when the access token expires, carries invalidation hints only | implemented ([ADR-0012](adr/0012-realtime-sse-invalidation.md)) |
| Alert merging: version compare-and-set with bounded retries; process-local locks only | implemented; **not a distributed lock** |
| Collector credentials and trust boundary | designed and lab-verified: [ADR-0014](adr/0014-linux-collector.md), [ADR-0015](adr/0015-nginx-collector.md), [day12-collector-lab.md](day12-collector-lab.md), [day13-nginx-lab.md](day13-nginx-lab.md); see [collectors.md](collectors.md) |
| TLS or HSTS in the shipped stack; branch protection on `main` | **not provided**. TLS is for the operator's reverse proxy. Branch protection is a repository setting and cannot be verified from the source |

### Known limitations and mitigations

| Limitation | Impact | Mitigation / plan |
|---|---|---|
| Access tokens are not individually revocable | A stolen token works until `exp` (15 minutes by default) | Role and `is_active` are re-read per request; password changes, deactivation and reactivation set `tokens_valid_from`, rejecting every token issued up to that second. Refresh families are revoked on password, role and activation changes and on logout |
| Rate-limit and lockout counters are in memory | Reset on restart, not shared across workers | Fine for the single-process model ([ADR-0002](adr/0002-in-process-event-bus.md)); needs a shared store to scale out |
| Client IP behind a proxy | Per-IP limits and audit IPs need a trusted proxy | `SOC_TRUSTED_PROXIES` (Compose defaults to the private ranges); only the LAST `X-Forwarded-For` entry from a trusted peer is used; earlier entries are ignored. Under Docker Desktop the client can appear as the Docker gateway address, i.e. a shared limit, never a spoofable one. Multi-proxy chains are unsupported. A TLS terminator or CDN in front of nginx puts every client in one bucket unless nginx is told to trust it: see [Client address, trusted proxies and rate limiting](#client-address-trusted-proxies-and-rate-limiting). IPv6 is limited per `/64` |
| Account lockout can be triggered by someone who knows a username | Temporary denial of service for that account (15 minutes) | The per-IP login throttle slows it; there is no unlock endpoint |
| Last-admin guard across several worker processes | An in-process lock serializes updates; a cross-process race is repaired by a post-update check that rolls back | Never leaves zero admins; run a single worker or add a database-level guard when scaling out |
| `POST /ingest/events` parses the body before API-key authentication | An unauthenticated client can make the server read and parse up to `SOC_INGEST_MAX_BODY_BYTES` per request before the `401` | Bounded by the body cap (1 MiB default) and the failed-key throttle |
| Storage failures mid-batch | Events not stored are reported per index (`failed`, safe to retry); a driver error that aborts a bulk insert can leave the outcome unknown | Send a `fingerprint` on every event so retries are idempotent |
| Duplicate detection is per API key and only for events with a `fingerprint` | Re-sent events without one are stored again | Collectors should always set it |
| Event metadata and descriptions are attacker-controlled text | Could be rendered unsafely by a consumer | Control characters are neutralized on ingest; the UI renders everything as text (no `dangerouslySetInnerHTML`) |
| Keys and tokens cross the network as bearer secrets | Interception on plain HTTP | Terminate TLS in front of the stack for any non-local use |
| `style-src 'unsafe-inline'` in the CSP | Inline styles are allowed (scripts are not) | Documented in the Day 18 report (L-8) |
| MongoDB traffic is not encrypted | Plain protocol between the backend and MongoDB | Both sit on an `internal` Docker network with no route out; add TLS if they are ever separated across hosts |
| Detection evaluates attacker-influenced event content | A crafted event could try to starve or confuse a rule | Events are re-validated on load (malformed ones are skipped and counted); rules are pure and never build queries or commands from event data; usernames are control-character stripped and capped; scans are capped (`SOC_DETECTION_MAX_EVENTS_PER_SCAN`, newest kept) and a failing rule is isolated |
| Account-based rules trust `metadata.username` from collectors | A compromised sender can fabricate or hide account names | Ingest keys are scoped and revocable; IP-based rules do not depend on it |
| Truncated scans | Oldest events are dropped, so a flood can hide older activity | Newest are kept; truncation is logged and reported; baseline rules are skipped rather than evaluated on partial history |
| No retention on alerts, incidents, history and audit records | They grow until the operator removes them | Only events expire (`SOC_EVENT_RETENTION_DAYS`) |
| MongoDB connection string | Credentials in a URI need RFC 3986 escaping | Prefer `SOC_MONGODB_USERNAME` / `SOC_MONGODB_PASSWORD` (any characters; Compose uses them) |

## 3. Authentication

| Control | Implementation |
|---|---|
| Password hashing | Argon2id through `pwdlib`, run off the event loop |
| Password policy | 12 to 128 characters; not in a small bundled list of common passwords; at least 4 distinct characters; must not contain the username |
| Generic failure | Unknown user, wrong password, locked or inactive account all return the same message; a dummy hash is verified for unknown users so timing does not reveal valid names |
| Access token | JWT, `HS256` only (pinned on decode; there is no RS256 option), 15 minutes by default (`SOC_ACCESS_TOKEN_TTL_MINUTES`, 1 to 60), required claims `sub`, `role`, `exp`, `iat`, `jti`, `iss` (`soc-lite`), `aud` (`soc-lite-api`). The role in the token is advisory: the database is authoritative on every request |
| Refresh token | 256-bit random value (`secrets.token_urlsafe(32)`), only its SHA-256 is stored. Cookie `soc_refresh`: `HttpOnly`, `SameSite=Strict`, path `/api/v1/auth` (never sent to the rest of the API), `Secure` forced in production and automatic or configurable elsewhere (`SOC_REFRESH_COOKIE_SECURE`) |
| Lifetime | Idle expiry 8 hours (slides on each rotation), absolute 30 days from the login (never extends); both configurable |
| Rotation and reuse | Every refresh issues a new token. Reuse of an already-rotated token outside a short grace window (`SOC_REFRESH_REUSE_GRACE_SECONDS`, default 10 s, treated as a concurrent request and answered `409` without revocation) revokes the whole family and ends the user's live streams |
| CSRF on cookie endpoints | `POST /auth/refresh` and `/auth/logout` require the header `X-Requested-With: soc-lite`, an `Origin` listed in `SOC_CORS_ALLOWED_ORIGINS`, and no `Sec-Fetch-Site: cross-site`. Failures are `403` and audited as `authz.denied`. Layered with `SameSite=Strict` |
| Login CSRF | `POST /auth/login` sets a session cookie, and `SameSite=Strict` does **not** stop a cross-site page from causing a cookie to be *stored* (verified in Chromium on Day 35) | Three independent layers: (1) a present `Origin` must be in `SOC_CORS_ALLOWED_ORIGINS` (`null`, malformed and unlisted values get 403, audited as `authz.denied` with `origin_not_allowed`, and never count as a failed password); (2) only `application/json` is parsed, so an HTML form or `no-cors` fetch cannot produce a login (422); (3) a cross-origin JSON request needs a CORS preflight that only allow-listed origins pass. **A missing `Origin` is accepted on login only**, because scripts and tools (curl, the collector's tests and labs, integrations) send none and a browser always sends one on a cross-site POST; refresh and logout still require it. A browser or extension that strips `Origin` is therefore covered by layers 2 and 3 only |
| Login throttling | Per client IP, in memory: `SOC_LOGIN_RATE_LIMIT_PER_MINUTE` (default 10); refresh and logout `SOC_REFRESH_RATE_LIMIT_PER_MINUTE` (default 30). There is no per-username rate limit; per-account protection is the lockout |
| Account lockout | `SOC_LOGIN_MAX_FAILURES` (default 5) failures lock the account for `SOC_LOGIN_LOCKOUT_MINUTES` (default 15); audited as `auth.lockout` |
| Credential changes | Password change, deactivation and reactivation set `tokens_valid_from` and revoke refresh families |
| First administrator | `python -m app.cli create-admin`: the password comes from an interactive prompt (never argv or environment), refuses to run if an active admin exists unless `--force`; `reset-admin-password` only resets an existing active admin. Both are audited without any secret |
| Docs endpoints | `/docs` and `/openapi.json` are disabled in production; `redoc` is never served |

See [ADR-0004](adr/0004-jwt-with-rotating-refresh-tokens.md).

## 4. Authorization

- Roles are hierarchical: `viewer` < `analyst` < `admin` (`users/schemas.py`).
- Every route declares its minimum role through `require_role` (or is an explicit public opt-out such as the health
  probes and login). The user is loaded from the database on each request, so demotion and deactivation apply
  immediately.
- A role failure returns `403` and writes an `authz.denied` audit record (actor, role, path, required role, IP,
  request id).
- Object-level rules live in services: only an admin can reopen a closed incident, only an active analyst or admin can
  be assigned a case, only admins change other users or rules.
- Tests: an anonymous scan of all registered routes (`test_route_security.py`), a full RBAC inventory and an operator
  matrix (`test_full_rbac_inventory.py`, `test_operator_rbac_matrix.py`), and a spec-driven workflow matrix that
  requires every alert and incident write to refuse a viewer (`test_workflow_rbac_matrix.py`).

Summary of who may do what (the complete table for the alert and incident workflow is in
[alerts-and-incidents.md](alerts-and-incidents.md#14-authorization-per-role)):

| Capability | viewer | analyst | admin |
|---|:-:|:-:|:-:|
| Read alerts, incidents, events, dashboard, rules | yes | yes | yes |
| List sources | no | yes | yes |
| Change alerts and incidents, add notes, assign, link, request a simulated response | no | yes | yes |
| Reopen a closed incident; run detection; run correlation; change rules | no | no | yes |
| Manage users, API keys, sources, playbooks; approve responses; read the audit log | no | no | yes |

## 5. API keys and sources

- **Format and storage.** `soclite_<8 hex prefix>_<secret>` with 256 bits of randomness in the secret. Only the
  SHA-256 of the full key is stored (a fast hash is appropriate for a high-entropy value). The full key is returned
  **once** at creation with `Cache-Control: no-store`; listings show the prefix, never the key or hash.
- **Verification.** Lookup by prefix, constant-time comparison (`hmac.compare_digest`) against a dummy hash when the
  prefix is unknown, so existing and unknown prefixes take comparable time. Keys longer than 128 characters or of the
  wrong shape are rejected before any lookup.
- **Scopes.** The only scope is `ingest:write`; a key without it is refused. API keys cannot call any user-facing
  route (those require a JWT).
- **Sources and `allowed_apps`.** A key can belong to a registered source. The key is valid only while the source is
  active (a disabled source looks exactly like a bad key to the caller; the reason is audited). If the source has
  `allowed_apps`, an event whose `source_app` is not listed is rejected per event; an empty list means no
  restriction.
- **Rotation and revocation.** `POST /sources/{id}/keys/{key_id}/rotate` issues a replacement and gives the old key an
  expiry (`grace_hours`, default 24, 0 to 168; `0` is immediate). `DELETE /api-keys/{id}` revokes at once. Both are
  audited (`source.key_rotate`, `apikey.revoke`). Issuing or rotating keys needs an admin; analysts can read sources.
- **Failure throttle.** A caller presenting a bad key is limited to 20 failures a minute per client IP (`429`);
  valid keys are never throttled by other clients' failures. Failures are audited as `apikey.auth.failure`.
- **Ingest rate limit.** `SOC_INGEST_RATE_LIMIT_PER_MINUTE` events per key (default 600, charged per event in a batch;
  must be at least the batch size).
- **Browser handling of a new key.** The Sources page keeps the value in component state only (not in a mutation
  cache, URL, storage, cookie, title or console), clears it on close, navigation, sign-out and after 2 minutes idle,
  and asks before closing an uncopied key. The page cannot clear the clipboard afterwards.

## 6. Input validation and injection defences

| Threat | Defence |
|---|---|
| NoSQL injection | Typed Pydantic inputs; repositories build queries from typed values only; metadata keys starting with `$`, containing `.` or control characters are rejected; `$where` is never used; audit filters are strict-pattern equality matches |
| Oversized payloads | `BodySizeLimitMiddleware` checks the declared `Content-Length` and the bytes actually received (`413`): 1 MiB (`SOC_INGEST_MAX_BODY_BYTES`, 1 KiB to 10 MiB) for `/ingest`, 64 KiB for every other POST, PUT or PATCH; batch size `SOC_INGEST_MAX_BATCH_SIZE` (default 500). Per event: description at most 1000 characters, `raw` at most 8192, metadata at most 3 levels, 50 entries, 64-character keys and 1024-character strings; timestamps more than 5 minutes in the future are refused |
| Mass assignment | Separate create and update schemas; `extra="forbid"` |
| Sort and filter abuse | Allow-listed sort and filter fields; unknown query parameters are `422`; keyset cursors are validated |
| Regex DoS | There is no free-text or regex search: event path and username filters are exact or anchored-prefix matches over a bounded time window |
| Identifier abuse | Object ids must be 24 hex characters; malformed ids are `404` or `422`, never `500` |
| XSS (event content is attacker-controlled) | React escaping; no `dangerouslySetInnerHTML`, `innerHTML` or `eval` in the frontend; control and direction characters made visible; strict CSP (scripts from `self` only) |
| Log injection | JSON logging escapes control characters; client request ids are echoed only if they match `^[A-Za-z0-9._-]{1,64}$` |
| Error disclosure | Errors are RFC 7807 `problem+json` with a request id; unexpected exceptions return a generic `500` and are logged server-side |
| Ingest validation | Each event is validated independently; a bad event does not block a good one; rejection messages carry location and message, never the submitted value |

## 7. Transport and HTTP hardening

- **CORS.** Explicit origin allow-list from `SOC_CORS_ALLOWED_ORIGINS`; `*` is rejected at startup, each origin must be
  `scheme://host[:port]` without path or credentials, and in production every origin must be `https`. Credentials are
  allowed (safe because origins are never wildcards). Methods: `GET, POST, PUT, PATCH, DELETE, OPTIONS`; request
  headers: `Authorization, Content-Type, X-Requested-With, X-Request-ID`; `X-Request-ID` is exposed; preflight cache
  `SOC_CORS_MAX_AGE_SECONDS` (default 600). With the shipped nginx the browser is same-origin, so CORS headers are not
  exercised; the Compose default now lists the nginx origin on `FRONTEND_PORT` (Day 29), and an unlisted origin is rejected on the cookie endpoints with 400/403 (verified); the same list is the `Origin` allow-list of the cookie endpoints, so it must contain the origin the
  browser actually uses (see [configuration.md](configuration.md)).
- **Security headers** (nginx, `frontend/nginx/security-headers.conf`, included in every location):

  | Header | Value |
  |---|---|
  | `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'` |
  | `X-Content-Type-Options` | `nosniff` |
  | `Referrer-Policy` | `strict-origin-when-cross-origin` |
  | `X-Frame-Options` | `DENY` |
  | `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` |

  Not set: `Strict-Transport-Security` (there is no TLS in the shipped stack). `/api/` responses carry
  `Cache-Control: no-store` (nginx replaces the backend's value), the live stream is `no-store` and unbuffered, hashed
  assets are immutable, and `index.html` is always revalidated. nginx runs with `server_tokens off` and the backend
  with `--no-server-header`. The backend itself does not add security headers: they come from nginx.
- **Proxy.** nginx forwards `X-Forwarded-For` (`$proxy_add_x_forwarded_for`); the backend trusts it only from
  `SOC_TRUSTED_PROXIES` and then reads only the last entry.
- **Live stream.** Server-Sent Events, authenticated by the bearer header (never a URL token), at most 5 streams per
  user and 200 in total by default, ended when the access token expires; messages are invalidation hints, not data
  ([ADR-0012](adr/0012-realtime-sse-invalidation.md)).
- **TLS** is the operator's responsibility (reverse proxy or load balancer) for any non-local use. In production the
  refresh cookie is always `Secure`, so sign-in over plain HTTP does not persist.

### Client address, trusted proxies and rate limiting

**What depends on the client address.** The login throttle (10 per minute), the refresh and logout throttle (30 per
minute), the throttle on failed API-key authentication, and the address recorded in audit entries and refresh-token
records. Account lockout is per account and does not depend on the address.

**How the address is chosen** (`get_client_ip`, `backend/app/core/deps.py`). The socket peer is the client unless the
peer is inside `SOC_TRUSTED_PROXIES`. For a trusted peer the **last** `X-Forwarded-For` entry is used, if it is a valid
IP; otherwise the peer. No other header (`X-Real-IP`, `Forwarded`, `True-Client-IP`, a CDN's own header) is ever read.

**Why the last entry, and why client-supplied headers are never trusted.** The shipped nginx sets
`X-Forwarded-For $proxy_add_x_forwarded_for`, which *appends* the address nginx itself saw to whatever the client
sent. Everything to the left of the last entry is text the client wrote. Believing the first or any earlier entry
would let a client pick its own rate-limit bucket and its own audit address by sending `X-Forwarded-For: 203.0.113.9`.
The last entry is the only one written by infrastructure we control. This assumes **exactly one trusted hop** (nginx).

**How a TLS terminator or CDN changes the trust boundary.** Production use normally puts another proxy in front of
the shipped nginx. Then nginx's `$remote_addr` is that proxy, nginx appends *its* address, and the backend sees one
client for everybody. Consequences: every user shares one login bucket, so a single client's failed attempts (or an
attacker's) make **everyone** receive `429` after 10 attempts a minute; and audit records show the proxy, not the
person. This is a configuration problem, not a code defect, and it is invisible in the shipped Compose setup. To
correct it, tell the SPA nginx which upstream addresses it may believe, so `$remote_addr` becomes the real client:

```nginx
# in the server block of frontend/nginx/default.conf, with YOUR front proxy's addresses
set_real_ip_from  <CIDR of the front proxy or load balancer>;   # repeat per range; never 0.0.0.0/0
real_ip_header    X-Forwarded-For;                              # or the header your provider documents
real_ip_recursive on;
```

No provider is assumed here: take the header name and the address ranges from your provider's documentation.

**Requirements for a correct setup.**
1. The front proxy must set or append the header itself and must not pass a client's value through unexamined.
2. `set_real_ip_from` lists only your proxies. A broad range lets anyone who can reach nginx choose their address.
3. `SOC_TRUSTED_PROXIES` lists only the backend's immediate peer (the nginx container or its network). The Compose
   default is all three private ranges; narrow it to the Compose subnet when it is known.
4. The backend must not be reachable except through nginx; otherwise any host in a trusted range could set the header.
5. Multi-proxy chains are not supported by the backend itself; terminate the chain in nginx as above.
6. **Verify** after deploying: fail a sign-in from two different machines and confirm the audit log shows two
   different addresses, neither of them your proxy.

**IPv6 and the rate-limit bucket.** One IPv6 subscriber or site normally owns an entire `/64`, so limiting per
address would let one client rotate through 2^64 addresses. The throttles therefore group IPv6 by `/64`
(`rate_limit_key`, `backend/app/common/ratelimit.py`). IPv4 is unchanged (one bucket per address); an IPv4-mapped IPv6
address (`::ffff:203.0.113.7`) shares the IPv4 bucket; anything that is not an IP address shares one fixed bucket
(fails closed). Audit records keep the full address. Trade-off: hosts that share a `/64` share a budget. That is one
site in the usual case; an operator that hands one `/64` to many unrelated users would throttle them together. The
prefix is a constant, not a setting, and addresses that embed IPv4 in other ways (NAT64, 6to4) are not unwrapped.

## 8. Docker and deployment hardening

From `docker-compose.yml` and the Dockerfiles:

| Control | MongoDB | backend | frontend (nginx) |
|---|---|---|---|
| Runs as | image entrypoint drops from root to the `mongodb` user (needs `CHOWN, SETUID, SETGID, DAC_OVERRIDE, FOWNER`) | non-root `app` (uid 10001) | `nginx-unprivileged` (uid 101), listens on 8080 |
| Capabilities | `cap_drop: ALL` plus the five above | `cap_drop: ALL` | `cap_drop: ALL` |
| `no-new-privileges` | yes | yes | yes |
| Read-only root filesystem | no (data volume) | yes, `tmpfs: /tmp`, named volume for model artifacts (directory mode 0700) | yes, `tmpfs: /tmp` |
| Health check | `mongosh` ping | stdlib probe of `/health` | `wget` of `/` |
| Networks | `data` (internal) | `data` and `app` (both internal) | `app` (internal) and `public` |
| Published ports | none | none | `127.0.0.1:${FRONTEND_PORT:-8080}` only |

- **MongoDB isolation.** Authentication is enabled by the root credentials supplied at first start; the backend uses
  a separate application user with `readWrite` on one database (created by `docker/mongo/create-app-user.js`) and
  never receives the root credentials. MongoDB is on the `data` network, which is `internal: true` (no route to the host
  or the internet) and has no published port.
- **No egress.** The `app` network is internal too, so the backend has no route out (it never calls anything; GeoIP is
  an offline file). The frontend is the only container on a network with a route out, for its published port.
- **Images.** The backend is a multi-stage build from locked dependencies (`uv sync --frozen --no-dev`) with no build
  tooling in the runtime image; the frontend serves a static build.
- **Startup guards in production** (`SOC_ENVIRONMENT=production`): debug off, MongoDB URI with credentials, JWT secret
  of at least 32 characters not starting with `change`, the refresh cookie `Secure`, HTTPS-only CORS origins; any
  violation stops the process. API docs are disabled.
- Network isolation and security headers are checked end to end by `scripts/docker-resilience.sh`.

## 9. Secrets management

- All secrets come from environment variables loaded by `pydantic-settings`; `SOC_JWT_SECRET`, the MongoDB password and
  URI are `SecretStr` and never logged. Compose refuses to start without `SOC_JWT_SECRET` and the MongoDB credentials
  (`:?` guards) and has no secret defaults.
- `.env` and `.env.*` (except `.env.example`) are git-ignored; `.env.example` holds placeholders only.
- Without `SOC_JWT_SECRET`, development and test get an ephemeral random key (tokens die on restart); production
  refuses to start. A configured secret shorter than 32 characters is rejected in every environment. Beyond the
  `change` prefix check in production, the app cannot recognise placeholder values, so generate real ones (for example
  `openssl rand -base64 48`).
- There is no seeded user with a built-in password: the first administrator is created with `app.cli create-admin`
  and a prompted password.
- CI runs **gitleaks** on every push and pull request.
- Simulated datasets use reserved documentation IP ranges and fictitious domains.
- A newly issued API key or initial user password in the browser is held in component state only (section 5).

Review notes from earlier days: a role inventory of every route and a per-action audit test
(`test_admin_audit_trail.py`) confirm that administrative actions leave one audit record with no password, key or
hash; residual risks are in [day14-operator-visibility.md](day14-operator-visibility.md).

## 10. Sensitive data, privacy and logging

### What is stored and who can see it

| Data | Where | Notes |
|---|---|---|
| Events (source IP, account name or handle, request path, user agent, free-text description, optional `raw` line) | `events` | Source IPs and account names are personal data. Retention `SOC_EVENT_RETENTION_DAYS` (default 30; `0` disables expiry). Never stored with locations |
| Alerts and incidents | `alerts`, `incidents`, `incident_alerts` | Copy only IPs and account names already in events (incidents cap 50 per kind). **No retention policy** |
| Notes and history | `activity` | Analyst free text, plain text, up to 4000 characters. No retention. Readable by viewers and above |
| Audit records | `audit_logs` | Actor id and role, action, outcome, target, client IP, request id, sanitized `details`. No user agent. No retention |
| Failed-login audit | `audit_logs` | The attempted username is recorded (truncated to 64 characters) in `details`, never a password; an operator who types a password into the username field would leave it there, so treat that field as sensitive |
| Refresh tokens | `refresh_tokens` | SHA-256 hash, client IP and user agent (200 characters), purged by a TTL index a day after the absolute limit |
| API keys | `api_keys` | Hash and prefix only |

### Redaction and sanitization

- **Audit.** Details are sanitized on write at every nesting level (keys containing `password`, `secret`, `token`,
  `key`, `hash` or `authorization` are dropped, strings cut to 200 characters, depth bounded) and sanitized again on
  read (also bounded in items). Audit records never contain note text, credentials or hashes; the audit read API is an
  explicit allow-list of fields.
- **Logs.** structlog redacts values whose key contains `password`, `passwd`, `secret`, `token`, `authorization`,
  `api_key`, `apikey` or `cookie` (recursively). Access logs record method, path (no query string), status, duration
  and request id: no bodies, headers, cookies or tokens. Control characters are escaped by the JSON renderer. The
  MongoDB URI is never logged.
- **Events.** Control characters are stripped on ingest; the collectors redact secret query values and URL credentials
  before sending ([collectors.md](collectors.md)).
- **API.** Public models are explicit allow-lists: fingerprints, internal ranks and entity keys never leave the
  server; the user model never returns hashes.
- **The storefront integration** sends only pseudonymous account handles (`acct-` plus 16 hex characters, a keyed hash
  of the login email, never the email) and never passwords or tokens ([aporia-integration.md](aporia-integration.md)).
  SOC-Lite cannot resolve a handle to a person.

### Privacy considerations

- Treat source IPs and account names as personal data: decide retention for alerts, incidents, history and audit
  records yourself (they have none), and the events' retention to fit your policy.
- Analyst notes and incident summaries are free text: do not paste credentials, tokens or customer personal data into
  them; notes are visible to every authenticated role and are not covered by redaction.
- **GeoIP** ([ADR-0017](adr/0017-geoip-and-suspicious-login.md)): lookups are local (a MaxMind-format file you supply,
  memory-mapped read-only); no address is sent anywhere; locations are computed in memory at detection time and never
  stored on events (an alert keeps country codes, a distance, elapsed time, a speed and the database build date).
  The database is third-party data: obey its licence. GeoIP is inaccurate; geo alerts are prompts to ask, not proof.
- **Incident correlation** can group unrelated people behind one shared address; the grouping reason is shown and an
  analyst can undo it ([alerts-and-incidents.md](alerts-and-incidents.md#2-limitations)).

## 11. Audit logging

Every security-relevant action writes an append-only record to `audit_logs` from the service layer (schema in
[database-schema.md](database-schema.md#audit_logs-append-only)). Writes are best effort: an audit-store outage is
logged (`audit.write_failed`) and does not fail the request. The repository's only mutation is `insert` (there is
deliberately no update or delete method) and the API has no write path. `GET /api/v1/audit` (admin) reads it with validated equality filters and
keyset pagination; each new query is itself recorded as `audit.read` (once, never for a follow-up page).

### Audit catalog (the `AuditAction` enum, `audit/schemas.py`)

| Domain | Actions |
|---|---|
| Authentication | `auth.login.success`, `auth.login.failure`, `auth.lockout`, `auth.logout`, `auth.refresh.success`, `auth.refresh.failure`, `auth.refresh.reuse_detected`, `auth.sessions_revoked` |
| Authorization | `authz.denied` (role failures, CSRF guard failures, a non-admin reopening a closed incident) |
| Users | `user.create`, `user.update`, `user.role_change`, `user.email_change`, `user.deactivate`, `user.reactivate`, `user.password_change` |
| System | `system.bootstrap_admin`, `system.admin_password_recovery` (CLI) |
| API keys and sources | `apikey.create`, `apikey.revoke`, `apikey.auth.failure`, `source.create`, `source.update`, `source.key_create`, `source.key_rotate` |
| Detection | `rule.enable`, `rule.disable`, `rule.params_update`, `detection.run` |
| Alerts | `alert.acknowledge`, `alert.assign`, `alert.unassign`, `alert.status_change`, `alert.reopen`, `alert.note_add`, `alert.ml_feedback` |
| Incidents | `incident.create`, `.update`, `.assign`, `.unassign`, `.status_change`, `.resolve`, `.close`, `.reopen`, `.note_add`, `.alert_link`, `.alert_unlink` (analysts); `incident.auto_create`, `.auto_link`, `.auto_reopen` (actor `system`); `incident.correlate` (admin run) |
| Response (simulated) | `playbook.create`, `playbook.update`, `response.request`, `response.approve`, `response.reject`, `response.cancel`, `response.run`, `response.finish`, `response.recover` |
| ML | `ml.run`, `ml.model_register` (operator CLI, actor `system`), `ml.integrity_failure` (tamper check failed, actor `system`, reason code only) |
| Audit | `audit.read` |

User deletion does not exist, so there is no `user.delete`.

Rules for audit records: never contain passwords, tokens, API keys or hashes; include actor id and role, outcome,
target, client IP and request id (not the user agent); never include note text (only its length).

## 12. ML model integrity

`joblib` artifacts are pickle-based and can execute code when loaded
([ADR-0006](adr/0006-isolation-forest-anomaly-detection.md)). Therefore:

- only models trained by SOC-Lite's own operator CLI (`ml-train`) are loaded; there is no model upload, train, activate
  or delete endpoint, so no HTTP caller can introduce an artifact;
- artifacts live in one fixed directory (mode 0700, files 0600, created exclusively without following symlinks); a
  directory open to group or others, an artifact writable by them, or an owner different from the running account is
  refused;
- `GET /ml/status` (viewer or above) never exposes hashes, file names, paths or library versions;
- the **trusted manifest is a MongoDB record** (`ml_models`), a separate trust domain from the files; the artifact name
  must match a strict pattern and the file must be a regular, non-symlink file whose size matches;
- the SHA-256 of the exact bytes is compared in constant time with the manifest **before** deserialization, and those
  verified bytes are what get loaded;
- the loaded object must be an `IsolationForest` whose feature count matches the manifest; models from other
  scikit-learn or NumPy versions or feature schemas are refused;
- a failed verification is reported as run status `model_error`, audited as `ml.integrity_failure` (reason codes only,
  one record per distinct failure per process) and logged; rule detection continues;
- only one model can be active (unique partial index);
- ML never acts on its score: the ML package cannot import user, API-key, source, ingestion, session or incident
  services (`tests/unit/ml/test_isolation_from_actions.py`); analyst feedback never retrains the model.

Residual risk: an attacker who can write both the model directory and the `ml_models` collection can execute code;
both are already full compromise of the data tier.

## 13. Simulated response playbooks (ADR-0019)

- **Nothing real happens.** The five actions are pure functions over data already in SOC-Lite; results are stamped
  `simulated: true` and `real_world_effect: "none"` by the engine, which refuses a handler that sets those keys. There
  is no real mode or flag ([ADR-0019](adr/0019-simulated-response-playbooks.md)).
- **Parameters never become commands.** Strict per-action models reject unknown keys; IPs go through `ipaddress`,
  names through narrow patterns; notes are plain text formatted into a fixed template; the UI renders them as text.
- **Separate permissions.** Reading is viewer; requesting and running are analyst; approving, rejecting and editing
  playbooks are admin. The service re-checks four-eyes: you cannot approve your own request unless
  `SOC_RESPONSE_ALLOW_SELF_APPROVAL=true` (default `false`), and a self-approval is recorded as such.
- **Server-side state machine** with compare-and-set; terminal states never change; the incident is re-validated at
  approval, before the run and before each step. An execution runs a frozen snapshot of its playbook.
- Residual risks: a malicious admin can create playbooks and approve a colleague's request but still produces only
  simulated records; executions have no retention policy.

## 14. Supply chain and CI

- Lockfiles: `uv.lock`, `package-lock.json`. Dependabot covers uv, npm, Docker and GitHub Actions
  (`.github/dependabot.yml`).
- CI (`.github/workflows/ci.yml`, `permissions: contents: read`): backend lint, type check and tests, `pip-audit`,
  frontend lint, type check, tests and build, `npm audit --audit-level=high`, and a gitleaks scan.
- Branch protection on `main` is a repository setting and is not verifiable from the source.
- Day 18 hardening review: no Critical or High findings; findings and their classification are in
  [day18-hardening-report.md](day18-hardening-report.md#security-findings).

## 15. Security testing

| Type | Examples |
|---|---|
| Authentication | expired, forged and wrong-audience tokens rejected; refresh reuse revokes the family; lockout triggers |
| Authorization | role matrices per endpoint; unauthenticated route scan; workflow RBAC matrix |
| Injection | `$ne`, `$gt`, `$where` payloads rejected; bounded filters |
| Input | oversized bodies and fields rejected; unknown fields rejected |
| Response safety | no process or network imports in the listed packages; `simulated` always true |
| Browser, real backend | Playwright against the real app: wrong-portal login leaves no refresh cookie, expiry and deactivation sign the user out, and (Day 36) no password or refresh-cookie value appears in any API response or console message |
| Secrets | gitleaks in CI; startup refuses weak secrets in production |
| Headers and isolation | security headers present on API responses and the backend has no route to the internet, checked by `scripts/docker-resilience.sh` |

## 16. Threat model summary (STRIDE)

| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | Stolen access token or refresh cookie | Short token lifetime, `HttpOnly` `SameSite=Strict` cookie, rotation and reuse detection, `tokens_valid_from` |
| Spoofing | Forged ingest source | Scoped, revocable, rotatable keys bound to a source and `allowed_apps`; failure throttle |
| Tampering | Forged or poisoned events | Key authentication, validation, size limits; senders are trusted only as far as their key (a compromised sender can still send false events) |
| Tampering | Edited audit trail | Append-only repository, no write API, admin-only read; an attacker with database write access can still alter it (no hash chaining) |
| Repudiation | Analyst denies closing an incident | Append-only audit with actor, role, IP and request id; history entries with the actor |
| Information disclosure | Stack traces, secrets in logs, hashes in responses | `problem+json` errors, log redaction, allow-listed response models, `no-store` on API responses |
| Information disclosure | Over-broad grouping exposes a neighbour's account in an incident | Reasons shown, analyst unlink; limitation documented |
| Denial of service | Log flood, login flood | Body, batch and per-key rate limits, scan caps, per-IP login and refresh throttles, SSE caps; lockout can itself be abused against one account |
| Elevation of privilege | Viewer calls an admin route; analyst reopens a closed incident | Dependency-enforced RBAC with database re-read, route scan and matrix tests, audited denials |
| Lateral movement from a compromised backend | Exfiltration or tool download | Internal-only networks, no egress, read-only filesystem, no capabilities, non-root, `readWrite`-only database user |
