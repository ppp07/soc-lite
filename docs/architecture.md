# Architecture

> Status: audited against the source tree (backend `app/`, `frontend/src/`, `collector/src/`,
> `docker-compose.yml`, `frontend/nginx/`) on the `docs/day-28-technical-documentation` branch. Every
> statement below was checked in code; where a design document describes something that was not built, this
> page says so. Progress and history are in [roadmap.md](roadmap.md); decisions are in [adr/](adr/README.md).

Related reading: [setup.md](setup.md) (run it), [configuration.md](configuration.md) (every setting),
[database-schema.md](database-schema.md) (collections and indexes), [api.md](api.md) (API design),
[security.md](security.md), [collectors.md](collectors.md), [detection-rules.md](detection-rules.md),
[alerts-and-incidents.md](alerts-and-incidents.md), [aporia-integration.md](aporia-integration.md),
[frontend.md](frontend.md).

## 1. System overview

### 1.1 What SOC-Lite does

SOC-Lite is a small Security Operations Center: it collects structured security events, stores them, runs
detection over them, raises alerts, groups related alerts into incidents, and presents all of it to analysts
in a web console. Response is **simulated only**: no code path blocks an address, disables an account or calls
out to any system ([ADR-0003](adr/0003-simulated-response-only.md)). It is a learning and demonstration
platform, not a hardened production product.

The workflow it demonstrates is: collect, normalise, detect, alert, investigate, respond (simulated).

### 1.2 Components

| Component | Location | Role |
|---|---|---|
| Backend | `backend/app` | FastAPI modular monolith: REST API, ingestion, detection, alerting, incidents, ML scoring, simulated response, SSE stream, audit |
| Frontend | `frontend/src` | React single-page application (the analyst console), served as static files by nginx |
| MongoDB | `mongo:8` image | The only datastore |
| Collector | `collector/src/soc_collector` | Separate standard-library-only process that tails Linux auth and nginx logs and posts events |
| External applications | outside this repository | Anything that can send structured JSON with an API key. [APORIA](#35-aporia-as-an-external-event-source) is the worked example |

### 1.3 Technology stack

| Layer | Technology (from `pyproject.toml`, `package.json`, Dockerfiles) |
|---|---|
| Backend | Python 3.12, FastAPI, Pydantic v2 and pydantic-settings, PyMongo async client, structlog, PyJWT, Argon2 (pwdlib), scikit-learn and numpy and joblib (ML), maxminddb (GeoIP), uvicorn; managed with uv |
| Frontend | React 19, TypeScript, Vite, Tailwind CSS 4, React Router, TanStack Query, Zod, Recharts, lucide-react; tests with Vitest, Testing Library and MSW |
| Datastore | MongoDB 8 |
| Collector | Python 3.12, standard library only ([ADR-0014](adr/0014-linux-collector.md)) |
| Delivery | Docker Compose (three services), nginx-unprivileged for the SPA and the proxy |
| CI | GitHub Actions: backend, collector, frontend, docker and secret-scan jobs (`.github/workflows/ci.yml`) |

### 1.4 Architectural approach

- **Modular monolith** ([ADR-0001](adr/0001-modular-monolith.md)): one deployable backend process, organised in
  feature modules with a consistent layering, so it could be split later. It is single-node by design:
  rate limiters, locks and the SSE hub live in process memory.
- **Store-then-scan detection.** Ingestion only validates and stores. Detection reads stored events on a
  schedule, on demand or from the CLI; it is not triggered per event.
- **No event bus.** [ADR-0002](adr/0002-in-process-event-bus.md) designed one and is marked "not implemented".
  Live updates are Server-Sent Events that carry invalidation hints only
  ([ADR-0012](adr/0012-realtime-sse-invalidation.md)).
- **The database is a trust boundary.** Input is validated at ingestion and the detection layer re-validates
  what it reads.
- **Advisory automation.** Detection, correlation, ML and playbooks only write records inside SOC-Lite.

### 1.5 Goals and non-goals

Goals: an end-to-end, testable SOC workflow; alerts that carry MITRE ATT&CK context
([mitre-attack.md](mitre-attack.md)); reproducible local operation with Docker Compose.

Non-goals: production monitoring, executing any real response action, horizontal scale.

### 1.6 System context

```mermaid
flowchart LR
    analyst([SOC analyst or admin]) -->|browser| fe["React SPA<br/>served by nginx"]
    fe -->|"REST /api/v1 and SSE /api/v1/stream"| be[FastAPI backend]
    col["soc-collector<br/>auth and nginx logs"] -->|"POST /api/v1/ingest/events<br/>X-API-Key"| be
    ext["External applications<br/>for example APORIA"] -->|"POST /api/v1/ingest/events<br/>X-API-Key"| be
    be <--> db[(MongoDB)]
    be --> models[("ML model artifacts<br/>volume")]
    geo[("Local GeoIP database<br/>optional MMDB file")] -.->|read only| be
```

## 2. Backend architecture

### 2.1 Layout

```
backend/app/
  main.py          create_app(): settings, lifespan, middleware, router mounting; app_factory() for uvicorn
  cli.py           operator commands (create-admin, detect, correlate, ml-train, ...)
  core/            config, security (Argon2, JWT), deps (settings, client IP), errors (RFC 7807),
                   logging, request_id, body_limit
  common/          context (ActionContext), ids, pagination (keyset cursors), ratelimit (in-memory)
  db/              client (async Mongo client, ping), deps (get_database), indexes (idempotent bootstrap)
  modules/
    auth/  users/  api_keys/  sources/  audit/  activity/
    ingestion/  events/  detection/  incidents/  response/  ml/  geoip/
    dashboard/  realtime/  health/
```

There is no separate `alerts` module: alert storage, the alert API and the alert workflow live in
`modules/detection` (`repository.py`, `router.py`, `workflow.py`, `workflow_router.py`, `transitions.py`).
There is no `parsing` module and no `simulator` package; raw log lines are parsed by the collector, not the
backend.

### 2.2 Module layering

Most modules follow the same pattern; the files that exist vary with what a module needs.

| File | Responsibility |
|---|---|
| `router.py` | HTTP endpoints, request and response models, authentication and role dependencies |
| `service.py` | Business logic; depends on repositories |
| `repository.py` | MongoDB access; the layer that builds queries |
| `schemas.py` | Pydantic models for API contracts and internal records |
| `deps.py` | FastAPI dependency wiring |

Modules cooperate through services (for example incidents call the activity and audit services). Pure,
database-free logic is kept apart where it matters: `detection/rules/*`, `incidents/correlation.py` (the
correlation planner), `response/actions.py`, `engine.py` and `transitions.py`, `ml/features.py`.

### 2.3 Application factory, middleware and lifespan

`create_app(settings)` builds the app. Request path, outermost first: CORS (explicit origins, credentials
allowed), request context (request ID), publish-on-write (SSE hints after successful writes), body-size limit
(65,536 bytes by default; the `/ingest` path has its own cap, `SOC_INGEST_MAX_BODY_BYTES`), then the routers.
Errors are RFC 7807 `application/problem+json` through one central handler. Interactive docs (`/docs`,
`/openapi.json`) exist outside production only.

The lifespan hook does the following, in order:

1. If `SOC_MONGODB_URI` is set, create the async client and register a readiness check that pings MongoDB and,
   the first time it succeeds, creates all indexes (idempotent, including the events TTL index). A failure at
   startup is fatal in production and logged otherwise.
2. Close out simulated playbook runs a previous process left half-way (`recover_stale`).
3. If `SOC_DETECTION_INTERVAL_SECONDS` is above 0, start the detection loop; after each run it publishes alert
   hints and, when `SOC_INCIDENT_CORRELATION_ENABLED` is true, runs incident correlation.
4. If `SOC_ML_ENABLED` is true and `SOC_ML_INTERVAL_SECONDS` is above 0, start the ML scoring loop.
5. On shutdown, cancel the background tasks and close the client.

State kept on `app.state`: settings, database handle, readiness checks, the realtime hub, a detection lock, a
correlation lock, ML runtime state, and the in-memory rate limiters (login, refresh, failed API keys,
ingest). Because these are per process, a second worker would have separate limits and locks; the unique
indexes (alert fingerprint, incident link, one active ML model, one active playbook run) are what guard
correctness across processes.

### 2.4 Routing

All business routes are mounted under `SOC_API_V1_PREFIX` (default `/api/v1`) in `main.py`: health, auth, users,
api-keys, sources, ingest, events, audit, detection rules, alerts, alert workflow, detection run, ml,
incidents, response, dashboard and the realtime stream. Unversioned `GET /health` (liveness) and `GET /ready`
(readiness, 503 when a check fails) are mounted at the root. The complete endpoint catalogue is in the API
reference ([api-reference.md](api-reference.md), design notes in [api.md](api.md)).

### 2.5 Authentication and authorization

Two independent mechanisms:

- **People: bearer access tokens.** `POST /auth/login` checks a username and an Argon2id password hash
  (a dummy verification runs for unknown users so timing does not reveal them), applies a per-IP rate limit
  and an account lockout, and returns a short-lived HS256 JWT (default 15 minutes) plus a rotating opaque
  refresh token in an `HttpOnly`, `SameSite=Strict` cookie (`soc_refresh`, path `<prefix>/auth`). Refresh
  rotates the token with reuse detection ([ADR-0004](adr/0004-jwt-with-rotating-refresh-tokens.md),
  [ADR-0011](adr/0011-refresh-token-implementation.md)); the two cookie endpoints additionally require a
  custom header, an allow-listed `Origin` and no cross-site fetch metadata.
- **Machines: API keys.** `POST /ingest/events` authenticates an `X-API-Key` header (scope `ingest:write`).
  A key may be bound to a registered **source**, and is valid only while that source is active; a disabled
  source looks exactly like a bad key to the caller. Failed attempts are throttled per client IP.

Authorization is role based: `viewer < analyst < admin`, declared per route with `require_role(minimum)`. The
user record is re-read from the database on every request, so deactivation, demotion and password changes
take effect immediately (tokens issued before `tokens_valid_from` are rejected). Denials are audited
(`authz.denied`). The client address used for limits and audit comes from `X-Forwarded-For` only when the
direct peer is in `SOC_TRUSTED_PROXIES`.

### 2.6 Ingestion and normalisation

`POST /ingest/events` (`modules/ingestion`) takes `{"events": [...]}`:

1. Authenticate the API key and resolve its source.
2. Reject batches above `SOC_INGEST_MAX_BATCH_SIZE` (413) and apply the per-key rate limit, counted in
   events (429 with `Retry-After`).
3. Validate every event on its own with the `EventIn` schema (`modules/events/schemas.py`): bounded and typed
   fields, normalised IP addresses, lower-case `source_app` and `action`, control characters replaced, bounded
   metadata that cannot carry `$` operators, timestamps not more than five minutes in the future. If the
   source defines `allowed_apps`, events from other apps are rejected.
4. Store the valid ones (`insert_many`); an optional client `fingerprint` makes redelivery idempotent through a
   unique index on (API key, fingerprint). The response reports `accepted`, `duplicates`, `rejected` and
   `failed` with HTTP 201, 207, 422 or 503 depending on the mix.
5. Record per-source counters (best effort) so the Sources page can show health.

Normalisation happens in two places. At ingestion the schema validates and canonicalises what is stored. At
detection time `detection/normalization.py` builds an immutable in-memory `NormalizedEvent` (IP scope,
account name, HTTP status, method, path, user agent, outcome flags) from the stored document; it never writes
back, so stored events stay exactly as received. GeoIP enrichment is a separate optional step applied only to
rules that declare `uses_geo`. Raw log lines are parsed by the collector before they arrive.

### 2.7 Detection engine

`DetectionService.run()` (`modules/detection/service.py`) loads the effective rule configuration (rule
defaults merged with per-rule overrides stored in `detection_rules`), loads recent events with bounded scans
(newest kept; a separate, larger bounded load for the long-horizon rules), normalises them and evaluates each
enabled rule. A rule is a pure class with declared MITRE ATT&CK technique(s), parameters and a window. The
registry (`detection/rules/__init__.py`) holds 22 rules; 6 of them ship disabled
(`web.server_errors`, the three long-horizon authentication rules, `auth.new_country_login` and
`auth.impossible_travel`). Events stored recently but stamped long ago (a forwarder catching up) are also
evaluated, within configured limits. Runs are triggered by the in-process interval loop,
`POST /detection/run` or `python -m app.cli detect`; all use the same service, and a lock prevents
overlapping runs inside one process. The rule catalogue and thresholds are in
[detection-rules.md](detection-rules.md).

### 2.8 Alert generation

A rule returns detections (entities, severity, evidence, event ids). `persist_detection` turns each into an
alert document keyed by a deterministic **fingerprint** (rule, entity and time bucket). A new fingerprint
inserts; an existing open alert is **merged**: the time range only widens, the count takes the larger value,
entities and evidence event ids are unioned (capped) and severity only escalates. Merges use a version
compare-and-set, so concurrent writers cannot lose updates, and the unique `fingerprint` index is the
cross-process guard. Alerts follow a validated lifecycle `new`, `acknowledged`, `in_progress`, `resolved` or
`false_positive` (with `resolved` and `false_positive` able to return to `in_progress`), with assignment,
notes and history kept in the `activity` collection (`detection/transitions.py`, `workflow.py`). Details:
[alerts-and-incidents.md](alerts-and-incidents.md), [day11-reliability.md](day11-reliability.md).

### 2.9 Incident correlation and lifecycle

Incidents are separate records from alerts; an alert belongs to at most one incident (unique index on
`incident_alerts.alert_id`). Grouping is manual (analysts link alerts) or automatic
([ADR-0018](adr/0018-incident-auto-grouping.md)):

- `incidents/correlation.py` is a pure, deterministic planner: two alerts are related only if they share an
  entity (an IP, or a non-generic account name) **and** their time ranges are within the window. Weak rules
  (`events.high_volume`, `ml.anomaly`, `auth.repeated_failed_login`) cannot start an incident.
- `incidents/auto_grouping.py` applies the plan idempotently and without transactions: alerts are claimed first
  through the unique link index, then the incident is created; a lost race counts as a conflict and leaves
  nothing behind. Closed incidents are never touched; resolved ones may be reopened inside
  `SOC_INCIDENT_REOPEN_WINDOW_SECONDS`. Analyst removals are remembered in `correlation_exclusions`.
- Lifecycle: `open`, `investigating`, `contained`, `resolved`, `closed`, with a validated transition table,
  mandatory resolution and closure details, priority, assignment, timeline and `origin` (`manual` or `auto`).
  Auto-grouping runs after each scheduled detection run when enabled, on demand through
  `POST /incidents/correlate`, or with `python -m app.cli correlate`.

### 2.10 ML anomaly detection (advisory)

`modules/ml` builds per-(source IP, window) features, scores them with a scikit-learn Isolation Forest, and
raises `source=ml` alerts through the same `persist_detection` path. Models are written only by the CLI
(`ml-train`), registered in `ml_models` with a SHA-256 checked before loading, and at most one is active. Scoring
runs outside requests (interval task, CLI or an admin-started background run), is bounded in events, windows,
alerts and time, and shares no lock with the rule engine ([ADR-0006](adr/0006-isolation-forest-anomaly-detection.md),
[ml-anomaly-detection.md](ml-anomaly-detection.md)). Evaluation figures come from synthetic data only.

### 2.11 Response simulation

`modules/response` stores versioned playbooks and executions with an approval lifecycle
(`pending_approval`, `approved`, `rejected`, `running`, `completed`, `partially_completed`, `failed`,
`cancelled`). A run executes steps from a closed registry of five actions (`block_ip`, `disable_account`,
`isolate_endpoint`, `collect_evidence`, `notify_analyst`), each a pure function that receives no database,
network or filesystem handle; the engine stamps every result as simulated with no real-world effect. A
partial unique index allows one active run per incident and playbook, and four-eyes approval is on unless
`SOC_RESPONSE_ALLOW_SELF_APPROVAL` is set ([ADR-0019](adr/0019-simulated-response-playbooks.md),
[response-playbooks.md](response-playbooks.md)).

### 2.12 GeoIP

`modules/geoip` is a read-only lookup over a local MaxMind-format database whose path is
`SOC_GEOIP_DB_PATH`. Without it every lookup is unknown and the two geo rules report themselves skipped. Nothing
is downloaded and no address leaves the process ([ADR-0017](adr/0017-geoip-and-suspicious-login.md),
[geoip-and-suspicious-login.md](geoip-and-suspicious-login.md)).

### 2.13 Database interaction

One async PyMongo client per process (`db/client.py`, with a server-selection timeout and `tz_aware=True`).
Repositories are the only code that builds queries. Index definitions live in `db/indexes.py` and are applied
idempotently at startup and by CLI commands; the events TTL index follows `SOC_EVENT_RETENTION_DAYS`.
Pagination uses keyset cursors over (timestamp, id). There are no multi-document transactions: correctness
relies on unique indexes and compare-and-set updates. Collections and indexes are listed in
[database-schema.md](database-schema.md).

### 2.14 Real-time stream (SSE)

`GET /api/v1/stream` is an authenticated Server-Sent Events stream. `PublishOnWriteMiddleware` publishes a
topic hint (`events`, `alerts`, `incidents`, `dashboard`) after a successful `POST`, `PUT`, `PATCH` or `DELETE`
under `ingest`, `alerts`, `detection` or `incidents`; in-process detection, correlation and ML runs publish
too. A CLI run is another process and publishes nothing. The stream carries no data: hints coalesce per
subscriber, the browser refetches over REST (so authorization stays in one place), the server re-checks the
user on every heartbeat and ends the stream when the token expires, and subscriber counts are capped globally
and per user.

### 2.15 Audit

`modules/audit` writes an append-only record of security-relevant actions (logins, denials, user and key
management, rule changes, alert and incident changes, ML and response actions, and audit reads). `GET /audit`
is admin-only and reading it is itself audited. Audit writes are best effort. This is distinct from the
`activity` collection, which holds the notes and history shown on alerts and incidents. See
[security.md](security.md).

## 3. Data flow

### 3.1 End-to-end pipeline

```mermaid
flowchart LR
    subgraph sources["Event sources"]
        col["soc-collector<br/>auth.log and nginx logs"]
        aporia["APORIA<br/>outbox delivery"]
        other["Other applications<br/>and scripts"]
    end

    col --> api
    aporia --> api
    other --> api

    api["POST /api/v1/ingest/events<br/>API ingestion"] --> authn["Authentication<br/>API key, source status,<br/>failure throttle"]
    authn --> val["Validation<br/>size, batch, rate limit,<br/>per-event schema, allowed_apps"]
    val --> store[("events collection<br/>dedupe by key and fingerprint<br/>TTL by ingested_at")]
    store --> det["Detection engine<br/>normalise in memory,<br/>22 rules, MITRE mapping"]
    store --> ml["ML scorer<br/>advisory, optional"]
    ml --> alerts
    det --> alerts[("alerts collection<br/>fingerprint dedupe and merge")]
    alerts --> corr["Incident correlation<br/>shared entity and time window"]
    corr --> inc[("incidents and incident_alerts")]
    store --> rest["REST API"]
    alerts --> rest
    inc --> rest
    rest --> ui["Analyst dashboard<br/>React SPA"]
    store -. "invalidation hints" .-> sse["SSE stream"]
    alerts -. "invalidation hints" .-> sse
    inc -. "invalidation hints" .-> sse
    sse -.-> ui
```

Timing: ingestion is synchronous and returns once events are stored. Detection runs later, on its interval
(60 seconds in Compose, off by default elsewhere), on demand, or from the CLI. Correlation runs after a
scheduled detection run when enabled. The UI is told what to refetch by the SSE stream and also polls as a
floor.

### 3.2 Sequence of one batch

```mermaid
sequenceDiagram
    autonumber
    participant Src as Event source
    participant API as Ingestion API
    participant DB as MongoDB
    participant Run as Detection run
    participant Hub as SSE hub
    participant UI as Dashboard

    Src->>API: POST /ingest/events with X-API-Key
    API->>API: authenticate, limit, validate each event
    API->>DB: insert_many (duplicates skipped by unique index)
    API-->>Src: 201, 207, 422 or 503 with counts
    API-->>Hub: hint events and dashboard
    Hub-->>UI: invalidate
    Note over Run: interval loop, POST /detection/run or CLI
    Run->>DB: read recent events and rule configuration
    Run->>Run: normalise, evaluate rules
    Run->>DB: insert alert by fingerprint, or merge with version check
    Run-->>Hub: hint alerts and dashboard (in-process runs only)
    Run->>DB: correlate alerts into incidents (when enabled)
    UI->>API: refetch alerts, incidents and dashboard
```

### 3.3 Where the stages live in code

| Stage | Code |
|---|---|
| Authentication of the source | `modules/ingestion/deps.py`, `modules/api_keys`, `modules/sources` |
| Validation and normalisation | `modules/events/schemas.py`, `modules/ingestion/service.py`, `modules/detection/normalization.py` |
| Event storage | `modules/events/repository.py` (`insert_many`, indexes in `db/indexes.py`) |
| Detection | `modules/detection/service.py`, `rules/`, `runner.py` |
| Alerts | `persist_detection` and `AlertsRepository` in `modules/detection` |
| Incident correlation | `modules/incidents/correlation.py`, `auto_grouping.py` |
| Analyst dashboard | `modules/dashboard` (summary, timeseries, top over a 24-hour window) and `frontend/src/features/dashboard` |

### 3.4 Collectors

`soc-collector` is a separate process (not part of the backend image). It follows log files with crash-safe
checkpoints, parses Linux authentication records and nginx access and error logs, maps them to the event
schema, and posts batches with retries that honour `Retry-After`. Delivery is designed to lose nothing and
store nothing twice (the backend de-duplicates through fingerprints). It is configured by a TOML file and an
API key supplied through the environment or a key file. See [collectors.md](collectors.md) and
[ADR-0015](adr/0015-nginx-collector.md). Syslog and journald are not supported.

### 3.5 APORIA as an external event source

APORIA (the sibling e-commerce application, a Next.js app) is not part of this repository, and SOC-Lite has no
special knowledge of it beyond conventions: it is simply a client of the same ingestion endpoint. According to
APORIA's own integration document (`docs/SOC-LITE-INTEGRATION.md` in that repository), it:

- reports security-relevant server-side events (failed and successful logins, admin access denied, checkout
  failures, inventory manipulation attempts and similar) over HTTPS to `POST /api/v1/ingest/events`;
- uses one SOC-Lite source and key per environment (`aporia-<environment>`), with `source_app` values
  `aporia-web` and `aporia-admin` listed in the source's `allowed_apps`;
- writes events to a local database outbox first and delivers them after the customer response, so a SOC-Lite
  outage never affects shoppers, and retries with the same `fingerprint` so redelivery is idempotent;
- sends pseudonymised account handles and never passwords, tokens, emails or request bodies;
- never reads SOC-Lite's database.

On the SOC-Lite side its events flow through exactly the pipeline in section 3.1. The
`detection/rules/ecommerce.py` module registers seven e-commerce rules (checkout failure burst, checkout
flagged, inventory manipulation, order transition abuse, admin access abuse, resource access probing,
auth rate-limit abuse), alongside the generic authentication and web rules. See
[aporia-integration.md](aporia-integration.md),
[ecommerce-integration-contract.md](ecommerce-integration-contract.md) and
[ecommerce-detection-coverage.md](ecommerce-detection-coverage.md).

## 4. Frontend architecture

The SPA lives in `frontend/src` and is described in more depth in [frontend.md](frontend.md).

### 4.1 Structure

| Directory | Contents |
|---|---|
| `main.tsx` | Entry: `QueryProvider`, `AuthProvider`, `LiveUpdates` (SSE), `RouterProvider` |
| `routes.ts`, `router.tsx` | The route table and the router built from it |
| `api/` | HTTP client (`http.ts`), in-memory token (`session.ts`), auth calls, SSE client (`stream.ts`), TanStack Query client and key factory, one module per API area, Zod `schemas/` |
| `features/` | One folder per area: `dashboard`, `events`, `alerts`, `incidents`, `rules`, `response`, `ml`, `sources`, `audit`, `admin`, `auth`, `live`, `workflow` (shared alert and incident workflow UI) |
| `layouts/`, `components/` | App shell (sidebar, topbar, mobile drawer), shared UI primitives in `components/ui` |
| `theme/`, `lib/`, `hooks/` | Design tokens and severity palette, formatting and safe-text helpers, small hooks |
| `sample/` | Simulated dashboard data, importable only from the dashboard's composition root and used only in development builds (`?sample=`) and tests |

### 4.2 Routing

`routes.ts` is the single table for navigation, titles and the router. `router.tsx` lazy-loads every page and
nests them under guards inside `AppShell` (with error boundaries so a crashing page keeps the navigation
usable):

| Route | Page | Guard |
|---|---|---|
| `/login` | Sign in | public |
| `/dashboard` (default), `/alerts`, `/alerts/:alertId`, `/incidents`, `/incidents/:incidentId`, `/events`, `/rules`, `/response`, `/response/executions/:executionId`, `/response/playbooks/:playbookId`, `/ml` | Operational pages | `RequireAuth` |
| `/sources` | Sources and API keys | `RequireAnalyst` (analyst or admin) |
| `/audit`, `/admin` | Audit log; users and roles | `RequireAdmin` |

Guards only shape the UI. The API authorises every request, and the 403 page is what a user without the role
sees.

### 4.3 Authentication and API layer

- The access token is held in module memory only (never `localStorage` or `sessionStorage`). A page reload
  restores the session by calling `/auth/refresh` with the `HttpOnly` cookie. The `AuthProvider` renews the
  token at 80% of its lifetime, retries transient failures with bounded back-off, and signs out (clearing the
  query cache) only on a definite "session over".
- `request()` in `api/http.ts` is the one place that attaches the bearer token, applies a timeout (10 seconds
  default), parses problem documents into a typed `ApiError`, validates every response with a Zod schema,
  and on a 401 attempts a single-flight refresh and replays the request once before signing out. The base URL
  is `VITE_API_BASE_URL` (default `/api/v1`), so requests are same-origin in both Vite dev (proxy) and Docker
  (nginx proxy).
- TanStack Query defaults: 30-second stale time, at most two retries and only for retryable errors. Query keys
  are built in one place and carry the data source so sample data can never be shown as live data.

### 4.4 Real time and analytics

`LiveUpdates` keeps one `fetch`-based SSE connection open while signed in (not `EventSource`, which cannot send
an `Authorization` header). `invalidate` hints map to query-key groups (`dashboard`, `alerts`, `incidents`),
and an empty hint after a reconnect refreshes everything. Lists and the dashboard also poll, as a floor under
the stream. The dashboard (`features/dashboard`) calls `/dashboard/summary`, `/dashboard/timeseries` and
`/dashboard/top` plus the alert and incident lists, and renders KPIs, an events area chart, alerts by severity
and ranked source IPs and users with Recharts, each chart with a table view. There is no third-party analytics
or tracking code in the frontend.

## 5. Infrastructure

### 5.1 Docker Compose services

`docker-compose.yml` (project name `soc-lite`) defines three services.

| Service | Image | Ports | Volumes | Networks | Health check | Depends on |
|---|---|---|---|---|---|---|
| `mongo` | `mongo:8` | none published | `mongo-data` at `/data/db`; init script `docker/mongo/create-app-user.js` mounted read-only | `data` | `mongosh` ping, every 10 s, 6 retries, 20 s start period | none |
| `backend` | built from `backend/Dockerfile` (`soc-lite-backend:local`), uvicorn on 8000 as UID 10001 | none published | `ml-models` at `/var/lib/soc-lite/models` | `data`, `app` | stdlib HTTP probe of `/health`, every 10 s, 5 retries, 10 s start period (in the Dockerfile) | `mongo` healthy |
| `frontend` | built from `frontend/Dockerfile` (`soc-lite-frontend:local`), nginx-unprivileged on 8080 | `127.0.0.1:${FRONTEND_PORT:-8080}` to 8080 | none | `app`, `public` | `wget` probe of `/`, every 10 s, 5 retries (in the Dockerfile) | `backend` healthy |

All three have `restart: unless-stopped`, `no-new-privileges` and dropped capabilities. The backend and
frontend run with a read-only root filesystem and a `/tmp` tmpfs. MongoDB keeps only the capabilities its
entrypoint needs to drop privileges (`CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE`, `FOWNER`).

Networks:

| Network | Internal | Members | Purpose |
|---|---|---|---|
| `data` | yes (no route to the host or internet) | `mongo`, `backend` | database traffic |
| `app` | yes | `backend`, `frontend` | the nginx to backend proxy |
| `public` | no (the only network with a route out) | `frontend` | the published port |

The backend therefore has no outbound route, matching its design (GeoIP is offline and detection never calls
out), and the frontend cannot reach MongoDB.

Volumes: `mongo-data` (database files) and `ml-models` (model artifacts; the image creates the directory
owner-only, 0700). Both persist across `down`; `down -v` deletes them. MongoDB root and application
credentials come from `.env`; the init script creates a `readWrite` user on one database only on the first
start of an empty volume, and the backend receives only the application credentials.

```mermaid
flowchart TB
    user(["Browser on the host"]) -->|"127.0.0.1 : FRONTEND_PORT to 8080<br/>network public"| fe

    subgraph compose["Compose project soc-lite"]
        fe["frontend<br/>nginx unprivileged :8080<br/>SPA and reverse proxy"]
        be["backend<br/>FastAPI uvicorn :8000<br/>detection, correlation, ML loops"]
        mongo[("mongo:8<br/>:27017")]
        v1[["volume mongo-data"]]
        v2[["volume ml-models"]]
    end

    fe -->|"network app: /api/ and /health"| be
    be -->|"network data: app user, authSource"| mongo
    mongo --- v1
    be --- v2

    mongo -. "healthy before start" .-> be
    be -. "healthy before start" .-> fe
```

### 5.2 Frontend container and nginx

The frontend image builds the SPA with Node 22 (`npm ci`, then `npm run build`, with `VITE_API_BASE_URL`
defaulting to `/api/v1`) and serves it with nginx-unprivileged (`frontend/nginx/default.conf`):

- `/assets/` is served as immutable, long-cached, and a missing asset is a real 404.
- `/api/v1/stream` is proxied to `backend:8000` with buffering and caching off and a one-hour read timeout.
- `/api/` is proxied to the backend with a 30-second read timeout; the backend's `Cache-Control` is replaced by
  `no-store`.
- `/health` is proxied to the backend. `/ready` is not proxied.
- Everything else falls back to `index.html`, which is always revalidated.
- Responses carry a strict Content-Security-Policy (everything `'self'`), `nosniff`, a referrer policy,
  `X-Frame-Options: DENY` and a permissions policy. The proxy sets `X-Forwarded-For`, which is why the Compose
  backend trusts private address ranges (`SOC_TRUSTED_PROXIES`).
- The upstream name `backend` is resolved at request time through Docker's DNS, so nginx starts even if the
  backend is down.

The browser talks to one origin (nginx), so no cross-origin call is made in this deployment; the CORS
allow-list still gates the cookie endpoints' origin check ([configuration.md](configuration.md)).

### 5.3 Limits of the deployment

Single backend process; in-memory rate limiter and locks; plain HTTP on loopback with no TLS or HSTS; no
backups or replica set configured; image tags are not pinned by digest
([day18-hardening-report.md](day18-hardening-report.md)). Production mode in the backend (https-only CORS,
secure cookies, no interactive docs) is intended for a TLS-terminated deployment that this repository does not
provide.

## 6. Architecture decision records

| ADR | Decision |
|---|---|
| [0001](adr/0001-modular-monolith.md) | Modular monolith with FastAPI |
| [0002](adr/0002-in-process-event-bus.md) | In-process async event bus behind an interface (accepted, not implemented) |
| [0003](adr/0003-simulated-response-only.md) | Automated response is simulated only |
| [0004](adr/0004-jwt-with-rotating-refresh-tokens.md) | Short-lived JWT + rotating opaque refresh tokens |
| [0005](adr/0005-mongodb-document-store.md) | MongoDB with PyMongo's async API |
| [0006](adr/0006-isolation-forest-anomaly-detection.md) | IsolationForest for anomaly detection |
| [0007](adr/0007-mitre-attack-mapping.md) | MITRE ATT&CK mapping as rule metadata |
| [0008](adr/0008-day5-backend-core-decisions.md) | Day 5 backend core decisions |
| [0009](adr/0009-day6-detection-engine.md) | Day 6 detection engine |
| [0010](adr/0010-day7-alert-and-incident-management.md) | Day 7 alert and incident management |
| [0011](adr/0011-refresh-token-implementation.md) | Refresh token implementation |
| [0012](adr/0012-realtime-sse-invalidation.md) | Realtime via polling plus SSE invalidation |
| [0013](adr/0013-long-horizon-authentication-rules.md) | Long-horizon authentication rules |
| [0014](adr/0014-linux-collector.md) | Linux authentication log collector |
| [0015](adr/0015-nginx-collector.md) | Nginx access and error log collection |
| [0016](adr/0016-operator-visibility.md) | Operator visibility: audit read API, event filters, operator UI, secret handling |
| [0017](adr/0017-geoip-and-suspicious-login.md) | GeoIP enrichment and suspicious-login rules |
| [0018](adr/0018-incident-auto-grouping.md) | Incident auto-grouping |
| [0019](adr/0019-simulated-response-playbooks.md) | Simulated incident response playbooks |
