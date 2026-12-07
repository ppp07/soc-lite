# Security Architecture

> Status: **design plus implementation status through build-log Day 11.** The table below is the authority on what is implemented; sections that describe planned controls say so. Deviations are recorded in the ADRs. **This is not a statement of production readiness**: there is no TLS/HSTS configuration, no distributed locking, no external security review and no security test pass yet (planned, Day 18).

SOC-Lite is a security tool, so it holds itself to the controls it would expect of the
systems it monitors.

## 1. Safety boundary: simulated response only

All automated and manual response actions are **simulated**. SOC-Lite will never:

- execute shell commands or call OS/network APIs as a response action,
- modify real firewalls, routers, cloud security groups or DNS,
- disable, lock or modify real user accounts in any external directory.

Response actions only write records to SOC-Lite's own collections (`response_actions`,
`blocklist`, and a `simulated_disabled` flag on simulated identities). This is enforced by:

- an allow-listed action catalog with no "run command" or external-integration types,
- `simulated: true` set server-side on every action record (not client-controllable),
- unit tests asserting that the response package imports no subprocess/socket/HTTP-client
  modules, and that every action type is in the simulated catalog.

See [ADR-0003](adr/0003-simulated-response-only.md).

## Implementation status (through Day 11)

| Control | Status |
|---|---|
| Argon2id hashing (`pwdlib`), 12-char policy + common-password list, constant-work login | implemented |
| Access JWT: 15 min, `sub/role/exp/iat/jti/iss/aud`, HS256 pinned, secret required (≥ 32 chars) and validated at startup in production | implemented |
| Refresh-token rotation and reuse detection, logout | implemented, backend and frontend (Day 8): `HttpOnly` cookie, silent refresh in `AuthProvider` ([ADR-0011](adr/0011-refresh-token-implementation.md)) |
| Login throttling per IP (in-memory) + account lockout (5 failures, 15 min) | implemented (`slowapi` not used) |
| RBAC `viewer` < `analyst` < `admin` via `require_role`; role/active re-read from the DB per request | implemented |
| Route scan: anonymous requests to every non-public route get `401` | implemented (behavioural test) |
| API keys for ingestion (`ingest:write`, SHA-256 at rest, shown once, revocable, failed-attempt throttle) | implemented |
| Payload limits: 1 MiB ingest, 64 KiB elsewhere (declared and streamed), 500-event batches, per-key event rate limit | implemented |
| NoSQL injection: typed inputs, `$`/dotted metadata keys rejected, allow-listed filters/sort, strict cursors | implemented |
| Audit trail (append-only) for auth, authz denials, users and API keys | implemented (subset of the catalog; no read API yet) |
| Audit also records `user.reactivate`; `tokens_valid_from` invalidates tokens on credential/active-state changes | implemented |
| MongoDB: auth enabled, internal network only, app user with `readWrite` on one database | implemented |
| Detection engine: pure rules over normalized events, bounded configurable params, admin-only rule changes (audited), alerts read-only over the API, no remediation (package covered by the no-process/no-network static test) | implemented (Day 6, [ADR-0009](adr/0009-day6-detection-engine.md)) |
| Alert workflow and incident management: every route needs a role (viewers read only, analysts change workflow fields, closed incidents reopen by admins only); status machines validated in the service layer and applied with compare-and-set; assignees must be active analysts/admins; allow-listed filters; notes stored as text and rendered as text; audit for every change (no note text); a spec-driven test fails if any alert/incident route lets a viewer write | implemented (Day 7, [ADR-0010](adr/0010-day7-alert-and-incident-management.md)) |
| Frontend sign-in: access token in memory only (no web storage), cleared with the query cache on sign-out or `401`; a reload restores the session from the refresh cookie | implemented (Day 7, silent refresh Day 8) |
| Security headers on the nginx image: `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Frame-Options: DENY`, `Permissions-Policy` | implemented (`frontend/nginx/security-headers.conf`); **no HSTS and no TLS** (local HTTP on `127.0.0.1` only) |
| ML model integrity: SHA-256 manifest verified before unpickling, failures audited as `ml.integrity_failure` | implemented (Day 9). ML is advisory and cannot block users, IPs or ingestion |
| Realtime: SSE stream with bearer-header auth, ends when the access token expires; carries invalidation hints only, never data | implemented (Day 8, [ADR-0012](adr/0012-realtime-sse-invalidation.md)) |
| Alert merging: version compare-and-set, bounded retries; process-local locks only | implemented (Day 11, [day11-reliability.md](day11-reliability.md)); **not a distributed lock** |
| Audit read API | implemented (Day 14, [ADR-0016](adr/0016-operator-visibility.md)): `GET /audit`, admin only, read-only, equality filters, keyset pagination, details sanitized again on read, every new query recorded as `audit.read` without recursion; the repository still has no update or delete. The Audit page (Stage 5) masks details a second time, renders them as text, never searches by itself and links only shape-checked ids |
| Security test pass, TLS/HSTS guidance, branch protection on `main` | **not done** (planned, Day 18; branch protection is an owner decision) |
| Collector credentials and the collector trust boundary (planned collectors will hold an ingest API key) | designed and lab-verified in Day 12 (merged): [ADR-0014](adr/0014-linux-collector.md), [lab report](day12-collector-lab.md): 0600 key file, never an argument or in config, verified TLS with no HTTP fallback, unprivileged user, no capabilities |
| Nginx collector inputs (Day 13): attacker-controlled request lines, user names, headers and error-log text | designed and lab-verified (Day 13, merged in #40): [ADR-0015](adr/0015-nginx-collector.md), [lab report](day13-nginx-lab.md): bounded fields and 16 KiB line cap, linear-time scanning, secret query values and URL credentials redacted, forged `$remote_user` and error-log trailers kept as data, `X-Forwarded-For` ignored (never read, sent or used for attribution), runs as an unprivileged user with no capabilities |

### Known limitations and mitigations (Day 5)

| Limitation | Impact | Mitigation / plan |
|---|---|---|
| Access tokens are not individually revocable | A stolen token works until `exp` (15 min default) | Role/`is_active` are re-read per request; password changes, deactivation and reactivation set `tokens_valid_from`, rejecting every token issued up to that second. Refresh families are revoked on password/role/activation changes and logout (ADR-0011) |
| Rate-limit and lockout counters are in memory | Reset on restart, not shared across workers | Fine for the single-process model (ADR-0002); needs a shared store to scale out |
| Client IP behind a proxy | Per-IP limits and audit IPs need a trusted proxy | `SOC_TRUSTED_PROXIES` (set in Compose); only the LAST `X-Forwarded-For` entry from a trusted peer is used (one hop; forged earlier entries are ignored). Under Docker Desktop the "client" may appear as the Docker gateway address, i.e. a shared limit, never a spoofable one. Multi-proxy chains are unsupported |
| Account lockout can be triggered by someone who knows a username | Temporary denial of service for that account (15 min) | Per-IP login throttle slows it; no unlock endpoint yet |
| Last-admin guard across several worker processes | An in-process lock serializes updates; a cross-process race is repaired by a post-update check that rolls back (both requests may then be rejected) | Never leaves zero admins; run a single worker or add a DB-level guard when scaling out |
| `POST /ingest/events` parses the body before API-key authentication | An unauthenticated client can make the server read and JSON-parse up to `SOC_INGEST_MAX_BODY_BYTES` per request before the 401 | Bounded by the body cap (1 MiB default) and the failed-key throttle; fix = authenticate in a router dependency and parse the body afterwards (deferred, resource-exhaustion class) |
| Storage failures mid-batch | Events not stored are reported per index (`failed`, safe to retry); a driver/network error that aborts a bulk insert can leave the outcome unknown | Send a `fingerprint` on every event so retries are idempotent; without it a retry after an unknown outcome can duplicate |
| Duplicate detection is per API key and only for events with a `fingerprint` | Re-sent events without one are stored again | Collectors should always set it |
| Metadata/description are attacker-controlled text | Rendered by a future UI or exported | Control characters are neutralized on ingest; consumers must still escape (React escaping, no `dangerouslySetInnerHTML`) |
| API keys and tokens cross the network as bearer secrets | Interception on plain HTTP | Terminate TLS in front of the stack for any non-local use |
| Detection evaluates attacker-influenced event content | A crafted event could try to starve or confuse a rule | Events are re-validated on load (malformed ones are skipped and counted); rules are pure and never build queries or commands from event data; usernames are control-char stripped and capped at 64; scans are capped (`SOC_DETECTION_MAX_EVENTS_PER_SCAN`, newest kept) and a failing rule is isolated |
| Account-based rules trust `metadata.username` from collectors | A compromised collector can fabricate or hide account names | Ingest keys are scoped and revocable; IP-based rules do not depend on it |
| Truncated scans (more than `SOC_DETECTION_MAX_EVENTS_PER_SCAN` events in a lookback) | Oldest events are dropped, so a flood can hide older activity | Newest are kept; truncation is logged and reported; baseline rules are skipped rather than evaluated on partial history (`rules_skipped_incomplete_history`) |
| Alerts have no status API yet | Alerts cannot be acknowledged/closed over HTTP | Lifecycle (analyst role, audited) arrives with the alerts milestone; closed alerts are never modified or re-raised by the engine |
| MongoDB connection | URI credentials need RFC 3986 escaping | Prefer `SOC_MONGODB_USERNAME`/`SOC_MONGODB_PASSWORD` (any characters; Compose uses them) |

## 2. Authentication

| Control | Design |
|---|---|
| Password hashing | Argon2id via `pwdlib` |
| Password policy | min 12 chars; reject top common passwords (small bundled list) |
| Access token | JWT, 15 min, claims `sub`, `role`, `exp`, `iat`, `jti`, `iss`, `aud`; HS256 (dev) with RS256 option |
| Refresh token | 256-bit opaque random value, stored as SHA-256 hash, `httpOnly; Secure; SameSite=Strict` cookie scoped to `/api/v1/auth` |
| Rotation | new refresh token on every refresh; reuse of a rotated token revokes the entire family |
| Login throttling | per-IP and per-username rate limits (`slowapi`) + account lockout with backoff |
| Generic errors | login failures return the same message whether the user exists or not |
| Self-monitoring | SOC-Lite's own login events are fed into its pipeline as events |

See [ADR-0004](adr/0004-jwt-with-rotating-refresh-tokens.md).

## 3. Authorization

- Role-based access control: `viewer` < `analyst` < `admin`.
- Enforced via FastAPI dependencies on **every** route; routers default to requiring
  authentication, and public routes are explicitly opted out.
- Object-level checks in services (e.g., only admins can modify other users, only admins can
  reopen a closed incident, only active analysts/admins can be assigned a case).
- A test reads the live OpenAPI document and requires every alert/incident write to refuse
  a viewer (`403`) and every read to allow one, so a new endpoint cannot ship uncovered.
- An automated test enumerates all registered routes and fails if any non-allow-listed
  route is reachable without authentication.

## 4. Input validation and injection defences

| Threat | Defence |
|---|---|
| NoSQL injection | Typed Pydantic inputs; repositories build queries from typed values only; reject keys starting with `$` or containing `.` in any user-supplied dict; never use `$where` |
| Oversized payloads | Request body limits; per-line length cap on ingest; batch size cap |
| Mass assignment | Separate create/update schemas; `extra="forbid"` |
| Sort/filter abuse | Allow-listed sort and filter fields |
| Regex DoS | Free-text search escapes regex metacharacters and caps length |
| XSS (log content is attacker-controlled) | React escaping; no `dangerouslySetInnerHTML`; strict CSP |
| Log injection | Structured JSON logging; control characters escaped in log output |

## 5. Transport and HTTP hardening

- CORS restricted to the configured frontend origin, credentials allowed only for it.
- Security headers: `Content-Security-Policy`, `Strict-Transport-Security` (when TLS),
  `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `frame-ancestors 'none'`.
  *Implemented today (nginx):* CSP, nosniff, `Referrer-Policy: strict-origin-when-cross-origin`,
  `X-Frame-Options: DENY` and `Permissions-Policy`. *Not implemented:* `Strict-Transport-Security`
  (there is no TLS yet).
- The live stream is Server-Sent Events authenticated by the bearer header (never a URL token);
  the earlier WebSocket-ticket design was not built ([ADR-0012](adr/0012-realtime-sse-invalidation.md)).
- TLS is terminated by a reverse proxy in any non-local deployment (guidance planned, Day 18).

## 6. Secrets management

- All secrets come from environment variables loaded by `pydantic-settings`.
- `.env` and `.env.*` (except `.env.example`) are git-ignored; `.env.example` contains
  placeholders only.
- `scripts/generate-dev-secrets` (planned) creates random local secrets.
- The app refuses to start in non-development mode with default/placeholder secrets.
- CI runs **gitleaks** on every push and PR.
- Seeded demo users get random passwords printed once at seed time; no hard-coded
  credentials in the repository.
- Simulated datasets use reserved documentation IP ranges (RFC 5737 / RFC 3849) and
  fictitious usernames/domains (`example.com`).
- **A newly issued API key in the browser (Day 14, Sources page).** The server returns the value once
  (`Cache-Control: no-store`). The page holds it in component state only: it is not requested through a React
  Query mutation (whose cache would keep it), and never put in a URL, `localStorage`, `sessionStorage`, a
  cookie, the document title, an attribute other than the one read-only field, a live region or the console.
  It is cleared when the dialog closes, on any navigation (including Back), on sign-out, and after 2 minutes
  without activity. Closing without having copied it or confirmed storing it asks first (Escape included).
  Copying uses the clipboard API; the page cannot clear the clipboard afterwards, so a copied key stays there
  until something else is copied. The same applies to a new user's initial password, which goes through a
  plain request (not a mutation cache) and is dropped after sending. Tests: `SourcesPage.test.tsx`,
  `AdminPage.test.tsx`, and a Chromium smoke test.

- **Day 14 final review (Stage 6).** Role inventory of every API route (`test_full_rbac_inventory.py`,
  `test_operator_rbac_matrix.py`, anonymous scan in `test_route_security.py`); each administrative action leaves
  one audit record with no password, key value or hash (`test_admin_audit_trail.py`); the frontend has no
  `dangerouslySetInnerHTML`, `innerHTML`, `eval`, web-storage use, console logging or data-driven `href`, and
  attacker-controlled event and audit text is rendered as text with control and direction characters made
  visible; `npm audit` reports no production vulnerabilities. Residual risks are listed in
  [day14-operator-visibility.md](day14-operator-visibility.md), Stage 6.

### 6.1 GeoIP, privacy and retention (Day 15, [ADR-0017](adr/0017-geoip-and-suspicious-login.md))

- Source IPs are personal data. GeoIP lookups are **local**: a MaxMind-format file you supply
  (`SOC_GEOIP_DB_PATH`), memory-mapped read-only. No address is sent to any service, and the
  detection and geoip packages are covered by the no-network/no-process static test.
- The database is an operator-supplied third-party file: obey its licence (GeoLite2 EULA and
  account; DB-IP Lite requires CC BY 4.0 attribution). No key, token or credential is used or stored.
- Locations are computed in memory at detection time and **never stored on events**. An alert keeps
  country codes, a distance, elapsed time, a speed and the database build date; no coordinates, and
  the alert's retention is that of alerts, the events' that of `SOC_EVENT_RETENTION_DAYS`.
- Records from the database are untrusted input: validated, bounded and stripped of control characters.
- GeoIP is inaccurate (see the ADR's limitations): alerts are prompts to ask the user, not proof,
  and nothing blocks an account or address.

### 6.2 Automatic incident grouping (Day 16, [ADR-0018](adr/0018-incident-auto-grouping.md))

- Grouping only writes SOC-Lite's own records (incidents, links, history, audit). It never blocks,
  contains or changes anything outside the application; the `incidents` package is covered by the
  no-network/no-process static test.
- RBAC: `POST /incidents/correlate` is admin only; reads viewer; every change analyst (reopening a
  closed incident stays admin only). Automatic changes are attributed to `system`
  (`incident.auto_create`, `incident.auto_link`, `incident.auto_reopen`), admin runs to the admin
  (`incident.correlate`); analyst unlinks record the exclusion in the audit details.
- Integrity: unique alert links, claim-before-create, a closed-incident guard after the write, and a
  compare-and-set reopen; closed incidents are never modified. Alerts are never edited.
- Inputs are stored alert documents (a trust boundary): malformed ones are skipped, strings come from
  validated fields, and the UI renders every value (titles, entities, reasons) as text; only valid IPs
  become links, built through URLSearchParams.
- Privacy: incidents copy only IPs and account names already present in alerts (capped at 50 per kind)
  and retain them as long as the incident exists. Incidents have no retention policy yet.

### 6.3 Simulated response playbooks (Day 17, [ADR-0019](adr/0019-simulated-response-playbooks.md))

- **Nothing real happens.** The five actions are pure functions over data already in SOC-Lite; their
  results are stamped `simulated: true` and `real_world_effect: "none"` by the engine, which refuses a
  handler that sets those keys. The `response` package is covered by the no-network/no-process static
  test, there is no real mode or flag, and adding a real action is a new ADR and a new module.
- **Parameters never become commands.** Strict per-action models reject unknown keys; IPs go through
  `ipaddress`, names through narrow patterns, notes are plain text without control characters and are only
  formatted into a fixed template. The UI renders every value (including stored notes and results) as
  text.
- **Separate permissions.** Reading is viewer; requesting and running are analyst; approving, rejecting and
  editing playbooks are admin. Every route has a role dependency (denials audited as `authz.denied`),
  and the service re-checks ownership and four-eyes: you cannot approve your own request unless
  `SOC_RESPONSE_ALLOW_SELF_APPROVAL=true`, and a self-approval is recorded as such.
- **Server-side state machine.** Every transition is validated and applied by compare-and-set; terminal
  states never change; the incident is re-validated at approval, before the run and before each step.
- **Integrity.** An execution runs the frozen snapshot of its playbook, so editing or disabling a playbook
  cannot alter an approved run (the approver sees the definition hash).
- **Audit.** `playbook.create`, `playbook.update`, `response.request`, `.approve`, `.reject`, `.cancel`,
  `.run`, `.finish`, `.recover`. Details carry references, counts and statuses, not step results or target
  lists; results are not secrets-bearing because no handler is given a credential.
- **Residual risks.** A malicious admin can create playbooks and approve a colleague's request, but still
  only produces simulated records. Executions have no retention policy, and results copy IPs and account
  names already present in alerts.

## 7. Audit logging

Every security-relevant action writes an append-only record to `audit_logs`
(schema in [database-schema.md](database-schema.md#audit_logs-append-only)).
Audit writes happen in the service layer so they cannot be bypassed by a new route.

### Audit catalog

| Domain | Actions |
|---|---|
| Auth | `auth.login.success`, `auth.login.failure`, `auth.lockout`, `auth.logout`, `auth.refresh.success`, `auth.refresh.failure`, `auth.refresh.reuse_detected`, `auth.sessions_revoked` |
| Authorization | `authz.denied` |
| Response (Day 17) | `playbook.create`, `playbook.update`, `response.request`, `response.approve`, `response.reject`, `response.cancel`, `response.run`, `response.finish`, `response.recover` |
| Audit | `audit.read` (an admin started an audit query: filters used and row count; written after the read, once per query, never for follow-up pages; Day 14) |
| Users | `user.create`, `user.update`, `user.role_change`, `user.email_change`, `user.deactivate`, `user.delete`, `user.password_change`, `system.admin_password_recovery` (CLI recovery) |
| API keys | `apikey.create`, `apikey.revoke`, `apikey.auth.failure` |
| Rules | `rule.enable`, `rule.disable`, `rule.params_update` (implemented Day 6), `detection.run` (admin-triggered run) |
| Alerts | `alert.acknowledge`, `alert.assign`, `alert.unassign`, `alert.status_change`, `alert.reopen`, `alert.note_add` (implemented Day 7); `alert.bulk_update` (planned) |
| Incidents | `incident.create`, `incident.update`, `incident.assign`, `incident.unassign`, `incident.status_change`, `incident.resolve`, `incident.close`, `incident.reopen`, `incident.note_add`, `incident.alert_link`, `incident.alert_unlink` (all implemented Day 7). An analyst's attempt to reopen a closed incident is recorded as `authz.denied` |
| Response | `playbook.create`, `playbook.update`, `playbook.delete`, `response.execute`, `response.approve`, `response.reject`, `response.revert`, `blocklist.remove` |
| ML | `ml.run` (admin-started scoring run), `alert.ml_feedback` (analyst verdict, no free text), `ml.model_register` (operator CLI registered and activated a model; actor `system`), `ml.integrity_failure` (a model artifact or manifest failed a tamper check; outcome `failure`, actor `system`, target the model version, details a reason code only) (all implemented Day 9) |
| Simulator | `simulator.run`, `simulator.stop` |
| System | `system.startup`, `system.config_warning` |

Rules for audit records:

- Never contain passwords, tokens, API keys or hashes.
- Include actor, role, outcome, target, IP, user agent and request ID.
- No API exists to modify or delete audit records.
- Tests assert that each action in the catalog is emitted by its corresponding operation.

## 8. ML model integrity

`joblib` artifacts are pickle-based and can execute code when loaded (implemented Day 9, see
[ADR-0006](adr/0006-isolation-forest-anomaly-detection.md)). Therefore:

- only models trained by SOC-Lite's own operator CLI (`ml-train`) are loaded; there is no model
  upload, train, activate or delete endpoint, so no HTTP caller can introduce an artifact;
- artifacts live in one fixed directory (mode 0700, files 0600, created exclusively) that is not
  under any upload path; a directory open to group/others, an artifact writable by them, or a
  directory/artifact owned by a different account than the one running SOC-Lite, is refused;
- `GET /ml/status` (viewer+) never exposes hashes, file names, paths or library versions;
- the **trusted manifest is a MongoDB record** (`ml_models`), a separate trust domain from the
  files. Its artifact name must match a strict pattern (no separators or traversal) and the file
  must be a regular, non-symlink file whose size matches;
- the SHA-256 of the exact bytes is compared (constant time) with the manifest **before**
  deserialization, and those verified bytes are what get loaded (no check-then-open race);
- the loaded object must be an `IsolationForest` whose feature count matches the manifest;
  models from other scikit-learn/NumPy versions or feature schemas are refused;
- a failed verification is reported as run status `model_error`, **audited as `ml.integrity_failure`**
  and logged, and affects nothing else (rule detection continues). Audited reasons are codes only
  (`hash_mismatch`, `size_mismatch`, `not_regular_file`, `artifact_permissions`,
  `directory_permissions`, `directory_owner`, `artifact_owner`, `invalid_artifact_name`, `unexpected_object_type`,
  `feature_count_mismatch`, `manifest_invalid`), never paths, hashes or file content. Operational
  failures (missing file, library or feature-schema drift, inactive manifest) are `model_error`
  but **not** tamper events, so the signal stays meaningful. One audit record is written per
  distinct failure per process (a periodic loop retries every run and must not flood the log); a
  successful load resets that. Model registration is audited as `ml.model_register`;
- only one model can be active (unique partial index);
- ML never acts on its score: the ML package cannot import user, API-key, source, ingestion,
  session or incident services (enforced by `tests/unit/ml/test_isolation_from_actions.py`);
- analyst feedback is stored for review and never retrains the model (poisoning).

Residual risk: an attacker who can write both the model directory and the `ml_models`
collection can execute code; both are already full compromise of the data tier. The
synthetic-data caveat is a safety property too: figures are labelled simulated everywhere they
appear so no one over-trusts the detector.

## 9. Supply chain and CI security

- Lockfiles: `uv.lock`, `package-lock.json`.
- Dependabot for Python, npm and GitHub Actions.
- CI: `ruff`, `mypy`, `pytest`, `pip-audit`, `eslint`, `tsc`, `vitest`, `npm audit`
  (high+), `gitleaks`.
- GitHub Actions use pinned major versions (kept current by Dependabot) and least-privilege `permissions:`.
- Containers run as non-root with dropped capabilities; MongoDB is never published to the host (see [architecture §7](architecture.md#7-deployment-local-docker)).
- Branch protection on `main` (required PR + passing CI) once CI is green.

### 9.1 Day 18 hardening review

A focused read-only review plus runtime checks produced no Critical or High findings. Two defects were
fixed (backend egress, missing API-path headers), a third (audit write-time sanitizer) was tightened, and the
rest are documented limitations. The full classification is in
[day18-hardening-report.md](day18-hardening-report.md#security-findings).

## 10. Security testing

| Type | Examples |
|---|---|
| AuthN tests | expired/forged/wrong-audience tokens rejected; refresh reuse revokes family; lockout triggers |
| AuthZ tests | role matrix per endpoint; unauthenticated route scan |
| Injection tests | `$ne`/`$gt`/`$where` payloads rejected; regex DoS inputs bounded |
| Input tests | oversized bodies/lines rejected; unknown fields rejected |
| Response safety tests | no forbidden imports in response package; `simulated` always true |
| Secrets | gitleaks in CI; startup refuses placeholder secrets in production mode |
| Headers | security headers present on responses, including API responses (`Cache-Control: no-store`, `nosniff`); checked end to end by `scripts/docker-resilience.sh` |
| Network isolation | the backend has no route to the internet and the frontend cannot reach MongoDB (`scripts/docker-resilience.sh`) |

## 11. Threat model summary (STRIDE)

| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | stolen access token | short TTL, refresh rotation, reuse detection |
| Tampering | forged ingest data | API keys with scopes; validation; raw log retention |
| Repudiation | analyst denies closing an alert | append-only audit log with request IDs |
| Information disclosure | stack traces, secrets in logs | problem+json errors, log redaction, gitleaks |
| Denial of service | log flood, login flood | bounded queues, size limits, rate limits |
| Elevation of privilege | viewer calls admin route | dependency-enforced RBAC + route scan test |
