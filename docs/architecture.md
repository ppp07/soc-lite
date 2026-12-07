# Architecture

> Status: **reconciled with the code at build-log Day 13.** Diagrams 2–4 show what is
> **implemented**; planned components are listed in §2.1 and are not drawn as if they existed. The
> original Day 1 design assumed an in-process event bus, a raw-log store and parsing inside the
> backend; the implementation chose structured-JSON ingestion, store-then-scan detection and
> Server-Sent Events invalidation instead ([ADR-0012](adr/0012-realtime-sse-invalidation.md)).
> Progress is tracked in [roadmap.md](roadmap.md).

## 1. Goals and non-goals

**Goals**

- Demonstrate a realistic, end-to-end Security Operations Center workflow:
  collect → normalize → detect → alert → investigate → respond.
- Clean, modular, testable code that a reviewer can follow module by module.
- Map detections to MITRE ATT&CK so alerts carry analyst-relevant context.
- Run reproducibly on a laptop via Docker Compose, on synthetic data for evaluation and on real
  logs once collectors exist (planned, Days 12–13).

**Non-goals**

- Production readiness or monitoring production networks (the platform may ingest real logs from
  systems we own, but it is not hardened or supported for production).
- Executing any response action against real infrastructure. All automated response is
  **simulated** (see [ADR-0003](adr/0003-simulated-response-only.md)).
- Horizontal scale. SOC-Lite is a single-node system designed so it *could* be split later.

## 2. System context

```mermaid
flowchart LR
    analyst([SOC Analyst / Admin]) -- HTTPS --> fe[React SPA]
    fe -- "REST /api/v1 + SSE /api/v1/stream" --> be[FastAPI backend]
    src[Any application or script<br/>structured JSON events] -- "POST /ingest/events<br/>API key" --> be
    be <--> db[(MongoDB)]
    be --> models[(ML model artifacts)]
```

### 2.1 Planned, not built

| Component | Status |
|---|---|
| Collectors (file tailer, parsers for Linux auth and Nginx lines) | Built (Days 12 and 13, both merged) as the separate `collector/` package running as its own process, decoupled from FastAPI; it sends structured events to the existing ingest endpoint. Syslog and journald are not built |
| Raw-line store (`raw_logs`) | Not implemented; no current plan |
| In-process event bus | Not implemented ([ADR-0002](adr/0002-in-process-event-bus.md) is a design that was not adopted) |
| GeoIP enrichment | Planned, provider to be chosen on Day 15 |
| Incident auto-grouping | Implemented (Day 16) |
| Response engine | Implemented (Day 17, simulated only) |
| Attack and traffic simulator | Planned in a different shape (see [simulation.md](simulation.md)) |

## 3. Container view

```mermaid
flowchart TB
    subgraph Browser
        SPA[React + TypeScript SPA<br/>Tailwind · Recharts · React Query]
    end

    subgraph Backend[FastAPI service - modular monolith]
        direction TB
        API[REST routers /api/v1]
        SSE[SSE stream /api/v1/stream<br/>invalidation hints]
        AUTH[Auth & RBAC]
        ING[Ingestion<br/>validate, store events]
        EVT[Events search]
        DET[Detection engine<br/>10 rules + MITRE mapping]
        ML[ML anomaly scorer<br/>advisory]
        ALR[Alerts<br/>lifecycle, merge]
        INC[Incidents + activity]
        SRC[Sources & API keys]
        AUD[Audit logger]
        DASH[Dashboard aggregations]
    end

    DB[(MongoDB)]

    SPA --> API
    SPA -. fetch stream .-> SSE
    API --> AUTH
    API --> ING & EVT & DASH & ALR & INC & SRC
    DET --> ALR
    ML --> ALR
    ALR -->|manual linking| INC
    API -. publish on write .-> SSE
    AUTH & ALR & INC & SRC & DET & ML --> AUD
    ING & EVT & DET & ML & ALR & INC & SRC & AUD & DASH & AUTH --> DB
```

The detection engine and ML scorer are started by an interval loop, `POST /detection/run` and
`/ml/run`, or the CLI (`python -m app.cli detect` / `ml-score`). They read stored events; they are not
triggered per event. Invalidation hints are published by the API process (after successful write
requests, and when an in-process detection or ML run creates or updates alerts). A CLI run is a
separate process and publishes nothing, so the dashboard picks its alerts up on the next poll.

## 4. Event pipeline (implemented)

```mermaid
sequenceDiagram
    autonumber
    participant Src as Event source
    participant Ing as Ingestion
    participant DB as MongoDB
    participant Run as Detection / ML run
    participant Alr as Alert persistence
    participant UI as Dashboard (SSE)

    Src->>Ing: POST /ingest/events (API key, JSON batch)
    Ing->>Ing: validate schema, size, rate limit
    Ing->>DB: insert events (fingerprint dedupe)
    Ing-->>UI: invalidate hint (events, dashboard)
    Note over Run: interval loop, API call or CLI
    Run->>DB: read events and rule configuration
    Run->>Run: evaluate rules / score windows
    Run->>Alr: detection (rule, severity, MITRE, evidence)
    Alr->>DB: insert by fingerprint, or merge with version compare-and-set
    Alr-->>UI: invalidate hint (alerts, only when the run is inside the API process)
    UI->>DB: refetch through REST
```

Analysts link alerts to incidents manually. The planned stages (collectors, parsing of raw lines,
geo enrichment, auto-grouping and simulated response) are described in the roadmap.

## 5. Backend design

> **GeoIP (Day 15).** `app/modules/geoip/` is a standalone offline lookup (`GeoResolver` protocol, MMDB
> implementation). The detection service enriches normalized events in memory for rules marked
> `uses_geo`; rules stay pure. See [ADR-0017](adr/0017-geoip-and-suspicious-login.md).

### 5.1 Layering

Every module under `backend/app/modules/<name>/` uses the same layers:

| File | Responsibility |
|---|---|
| `router.py` | HTTP endpoints, request/response models, auth dependencies. No business logic. |
| `service.py` | Business logic. Pure where possible; depends on repository interfaces. |
| `repository.py` | MongoDB access only. The only layer that builds queries. |
| `schemas.py` | Pydantic v2 models (API contracts and internal DTOs). |
| `deps.py` | FastAPI dependency wiring for the module. |

Modules talk to each other through **services**, never through another module's
repository. (No event bus exists; see §2.1.)

### 5.2 Folder structure (target; items marked *planned* do not exist yet)

```
soc-lite/
├── backend/
│   ├── app/
│   │   ├── main.py            # app factory, lifespan, router mounting
│   │   ├── core/              # config, security primitives, logging, error handlers
│   │   ├── db/                # Mongo client, index bootstrap, seed
│   │   ├── common/            # pagination, time utils, shared types (event bus: not built)
│   │   ├── modules/
│   │   │   ├── auth/  users/  audit/
│   │   │   ├── ingestion/     # HTTP ingest (collectors are planned as a separate package)
│   │   │   ├── sources/ api_keys/  # source registry and API keys
│   │   │   ├── parsing/       # (planned) not built; parsing will live in the collector package
│   │   │   ├── events/
│   │   │   ├── detection/     # engine, rules/, mitre.py
│   │   │   ├── ml/            # features, train, detector, registry
│   │   │   ├── alerts/  incidents/
│   │   │   ├── response/      # (planned) playbooks, actions (simulated), executor
│   │   │   ├── dashboard/  realtime/  activity/
│   │   └── simulator/         # (planned) not built; ML synthetic data lives in modules/ml
│   ├── tests/                 # unit/ + integration/ + security/
│   ├── pyproject.toml         # managed with uv
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── api/  components/  features/  hooks/  layouts/  lib/  pages/  sample/  theme/
│   ├── package.json
│   └── Dockerfile
├── docs/
├── scripts/
├── .github/
├── docker-compose.yml
└── .env.example               # placeholders only
```

### 5.3 Modules

| Module | Responsibility |
|---|---|
| **Ingestion** | *Implemented.* `POST /api/v1/ingest/events` (API key or per-source key): structured JSON only, batches of up to 500 events, 1 MiB body limit, rate limited, fingerprint-based de-duplication. *Planned:* a file tailer and syslog listener in a separate collector package; raw-line storage is not planned. |
| **Parsing & normalization** | Raw lines are parsed by the collector (Linux auth, Day 12; Nginx access and error logs, Day 13), not by the backend. The rule-facing normaliser only reads fields (`metadata.username`, `metadata.status_code`, and for `web.*` rules `method`, `path` and `user_agent`). |
| **Event bus** | *Not built* ([ADR-0002](adr/0002-in-process-event-bus.md) was not adopted). Notifications use SSE invalidation hints published on write. |
| **Detection engine** | *Implemented.* Scan-based: runs registered rules over stored events from an interval loop, the API or the CLI. Each rule declares its MITRE ATT&CK technique(s). Rule parameters live in `detection_rules`; there is no rules UI yet. Alert merging uses a version compare-and-set; locks are process-local ([day11-reliability.md](day11-reliability.md)). See [mitre-attack.md](mitre-attack.md). |
| **Suspicious login rules** | *Partly implemented.* Success after repeated failures and unusual source IP exist. Impossible travel, new country and off-hours need GeoIP and are planned (Day 15). |
| **Brute-force rules** | *Implemented.* Classic repeated-failure and brute-force, slow brute force, password spraying and distributed brute force (the last three are long-horizon rules, off by default; [ADR-0013](adr/0013-long-horizon-authentication-rules.md)). |
| **ML anomaly detection** | `modules/ml` (Day 9, advisory only): features per (source IP, window), scikit-learn `IsolationForest`, a verified model registry (manifest in MongoDB, SHA-256 checked before unpickling), a background scorer that raises `source=ml` alerts through the shared `persist_detection` path, analyst feedback and a synthetic evaluation harness. Runs outside requests, never raises into the rule engine, and cannot block users or IPs. See [ml-anomaly-detection.md](ml-anomaly-detection.md) and [ADR-0006](adr/0006-isolation-forest-anomaly-detection.md). |
| **Alert manager** | Deduplicates findings via fingerprint + suppression window (Day 6). Day 7 adds the lifecycle `new → acknowledged → in_progress → resolved / false_positive` with a validated transition table, assignment, resolution reasons, reopening, notes and history (`modules/detection/workflow.py`, `transitions.py`); alert storage stays in the detection module. |
| **Response playbooks (simulated)** | `modules/response` (Day 17, [ADR-0019](adr/0019-simulated-response-playbooks.md)): playbook definitions with versions and hashes, an approval lifecycle, and a run loop whose only effect is `simulate()`, a stamped description from a closed five-action registry. Pure logic (`actions`, `engine`, `transitions`) is separate from persistence (`repository`, `service`); an execution freezes its playbook definition, steps persist as they finish, and a partial unique index prevents duplicate active runs. Nothing leaves SOC-Lite. |
| **Incident manager** | `modules/incidents` (Day 7): incidents with references, severity/priority, a validated status machine, assignment, mandatory resolution/closure details and alert linking via `incident_alerts` (an alert belongs to at most one incident). Alerts and incidents are separate records: closing an incident never edits its alerts. Grouping is manual or automatic (Day 16, [ADR-0018](adr/0018-incident-auto-grouping.md): a pure correlation planner plus an applier that claims alerts through the unique link index, so concurrent runs cannot create duplicates); MTTA is not computed (MTTR is on the dashboard when data exists). |
| **Activity** | `modules/activity` (Day 7): append-only notes and history shared by alerts and incidents; the source of the alert history and incident timeline. Distinct from the audit log. |
| **Response engine** | *Planned, not built.* Playbooks (`trigger → actions`), auto or approval mode, dry-run, revert. Actions write only to SOC-Lite's own collections. |
| **Audit** | Append-only record of security-relevant actions. See [security.md §7](security.md#7-audit-logging). |
| **Dashboard** | *Implemented.* Aggregation endpoints for KPIs, time series and top-N over stored data. |
| **Realtime** | *Implemented* (`modules/realtime`): a Server-Sent Events stream (`GET /api/v1/stream`) of invalidation hints published after writes by `PublishOnWriteMiddleware`. The browser refetches over REST; the stream carries no data. See [ADR-0012](adr/0012-realtime-sse-invalidation.md). |
| **Simulator** | *Not built as designed.* Seeded synthetic generators exist only for ML evaluation. See [simulation.md](simulation.md). |

### 5.4 Error handling and validation

- All request bodies and query params are Pydantic models with explicit constraints
  (lengths, enums, ranges). Unknown fields are rejected on write endpoints.
- Errors are returned as RFC 7807 `application/problem+json`, with a stable `type`
  and a request ID. Internal exceptions never leak stack traces to clients.
- Domain errors (`NotFound`, `Conflict`, `PermissionDenied`, `ValidationFailed`) are
  raised by services and mapped to HTTP by a central handler.
- Pipeline errors (e.g., a parser crash) are isolated: the failing record is flagged and
  logged; the pipeline continues.

## 6. Frontend design

See [frontend.md](frontend.md) for the full frontend architecture, design system and
current limitations.

**Implemented:** the application shell and routing, the design system, the API client, sign-in
with in-memory access token and silent refresh through an `HttpOnly` cookie, a route guard, the
live Dashboard, Alerts, Incidents and ML pages, and an SSE hook that invalidates React Query caches.

- **Stack:** React 19 + TypeScript (Vite), Tailwind CSS 4, Recharts, React Router,
  TanStack Query, Zod.
- **Routing:** one route table (`src/routes.ts`) drives the navigation, placeholder pages
  and the router. Pages are lazy-loaded; error boundaries keep the shell usable if a page
  crashes.
- **API layer:** a single `request()` function validates every response with Zod and
  throws a typed `ApiError`; React Query handles caching and retries (transient failures
  only).
- **Realtime:** the browser reads `GET /api/v1/stream` with a `fetch` stream (the bearer token
  goes in a header, which `EventSource` cannot send) and invalidates the matching queries; see [ADR-0012](adr/0012-realtime-sse-invalidation.md).

**Operator pages (Day 14):** Events, Rules, Sources, Administration and Audit are live over the existing
APIs plus the admin-only `GET /audit` ([ADR-0016](adr/0016-operator-visibility.md)). Cross-cutting rules: the
role guards in the router are convenience and the API authorises every call; secrets (a new API key, an
initial password) live in component state only and never in a URL, storage or query cache; attacker-controlled
text is rendered as text with control characters made visible; and the Audit page never searches by itself,
because every search is itself recorded (`audit.read`).

**Still a placeholder:** the Response page (see [roadmap.md](roadmap.md), Day 17).

## 7. Deployment (local Docker)

`docker-compose.yml` runs three services:

| Service | Image | Notes |
|---|---|---|
| `mongo` | `mongo:8` | Authentication enabled, named volume `mongo-data`, **no published port**, internal-only network. Holds all application data. |
| `backend` | `backend/Dockerfile` (python slim, uv-resolved venv) | Non-root (UID 10001), read-only root filesystem, all capabilities dropped. Reachable only through the frontend proxy. |
| `frontend` | `frontend/Dockerfile` (Node build, unprivileged nginx) | Non-root, port 8080 published on `127.0.0.1` only. Serves the SPA with `index.html` fallback and proxies `/api/` and `/health` to the backend. |

The browser talks to a single origin (nginx), so no CORS round-trip is needed and the
backend URL never appears in the public bundle. The nginx proxy disables buffering for the SSE route. Networks: `data` (internal; mongo and
backend), `app` (internal; backend and frontend) and `public` (frontend only, the only network with a
route out). The backend has no route to the internet (Day 18: it never calls out, GeoIP is offline). Start-up order is enforced with health checks
(`mongo` → `backend` → `frontend`). Configuration comes from environment variables;
`.env.example` documents them with placeholders. TLS termination and a hosted production
deployment are out of scope for now; the backend's production mode (https-only CORS)
is intended for that stage.

## 8. Architecture decision records

| ADR | Decision |
|---|---|
| [0001](adr/0001-modular-monolith.md) | Modular monolith with FastAPI |
| [0002](adr/0002-in-process-event-bus.md) | In-process async event bus behind an interface |
| [0003](adr/0003-simulated-response-only.md) | Automated response is simulated only |
| [0004](adr/0004-jwt-with-rotating-refresh-tokens.md) | Short-lived JWT + rotating opaque refresh tokens |
| [0005](adr/0005-mongodb-document-store.md) | MongoDB with PyMongo's async API |
| [0006](adr/0006-isolation-forest-anomaly-detection.md) | IsolationForest for anomaly detection |
| [0007](adr/0007-mitre-attack-mapping.md) | MITRE ATT&CK mapping as rule metadata |
| [0008](adr/0008-day5-backend-core-decisions.md) | Day 5 backend core decisions |
| [0009](adr/0009-day6-detection-engine.md) | Day 6 detection engine |
| [0010](adr/0010-day7-alert-and-incident-management.md) | Day 7 alert and incident management |
| [0011](adr/0011-refresh-token-implementation.md) | Refresh token implementation |
| [0012](adr/0012-realtime-sse-invalidation.md) | Realtime via SSE invalidation (supersedes the WebSocket design) |
| [0013](adr/0013-long-horizon-authentication-rules.md) | Long-horizon authentication rules |
