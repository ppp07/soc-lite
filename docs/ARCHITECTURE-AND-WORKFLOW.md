# Architecture and workflow (final summary)

A one-document summary for evaluators. The authoritative, audited description is
[architecture.md](architecture.md); this page restates the parts needed to follow the demonstration and says
which parts were verified on Day 30. Where this page and the code disagree, the code wins.

SOC-Lite is a small Security Operations Center for learning and demonstration: it collects structured security
events, stores them, runs detection, raises alerts, groups related alerts into incidents, and shows everything in
a web console. Response is **simulated only**. It is not a hardened production product and no production
deployment was tested.

## 1. Components

| Component | Where | Role |
|---|---|---|
| Backend | `backend/app` | FastAPI modular monolith: authentication, ingestion, normalisation, detection (22 rules), alerts, incident correlation and lifecycle, advisory ML scoring, simulated response, live stream, audit |
| Frontend | `frontend` | React single-page console, served by nginx, which also proxies `/api/` and `/health` to the backend |
| Database | MongoDB 8 | Events, alerts, incidents, users, sources, keys, audit |
| Collector | `collector` | Standard-library Python agent that tails `auth.log` and nginx logs and posts events to the ingestion API |
| APORIA | separate repository | Example producer: an e-commerce application that sends security events (not modified) |

## 2. Deployment topology (Docker Compose)

```mermaid
flowchart LR
    user["Browser<br/>127.0.0.1:FRONTEND_PORT"] --> fe
    subgraph public["network: public"]
        fe["frontend (nginx)<br/>read-only, user 101"]
    end
    subgraph app["network: app (internal)"]
        be["backend (FastAPI)<br/>read-only, user 10001"]
    end
    subgraph data["network: data (internal)"]
        db[("mongo 8<br/>authenticated")]
    end
    fe -->|"/api/ and /health"| be
    be --> db
    col["collector host<br/>(outside Compose)"] -->|"POST /api/v1/ingest/events<br/>via the frontend port"| fe
    aporia["APORIA"] -->|"POST /api/v1/ingest/events"| fe
```

Mermaid diagrams in this repository are **syntax-checked only, not visually verified** (no renderer was
available). The facts in the diagram were checked against `docker-compose.yml` and the running stack:

- Only the frontend publishes a port, on `127.0.0.1`. The backend and MongoDB publish nothing.
- `data` (MongoDB and backend) and `app` (backend and frontend) are internal; `public` (frontend) is not.
  The frontend cannot reach MongoDB; the backend can (checked).
- MongoDB requires authentication (an unauthenticated read is refused) and the backend uses a least-privilege
  `readWrite` user.
- Backend and frontend: read-only root filesystem, all capabilities dropped, `no-new-privileges`, non-root.
  **MongoDB is different:** its root filesystem is writable, it starts as root and drops to `mongodb`, and it
  keeps five capabilities (`CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE`, `FOWNER`).
- nginx adds CSP, `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy` and
  `Permissions-Policy`. There is **no HTTPS and no HSTS**.
- Through nginx only `/health` and `/api/v1/*` reach the backend: `/api/v1/ready` is 404, and `/docs` and
  `/openapi.json` return the single-page app, not Swagger.
- No memory or CPU limits are set.

## 3. Workflow

```mermaid
flowchart LR
    src["Event sources<br/>collector, APORIA, other"] --> ing["Ingestion<br/>API key, validation,<br/>rate limit, dedupe"]
    ing --> ev[("events")]
    ev --> det["Detection<br/>22 rules (16 on by default)"]
    det --> al[("alerts")]
    al --> cor["Incident correlation<br/>shared entity + time window"]
    cor --> inc[("incidents")]
    ev --> api["REST API"]
    al --> api
    inc --> api
    api --> ui["Analyst console"]
    ev -. "refetch hints (SSE)" .-> ui
```

| Stage | What happens | Verified on Day 30 by |
|---|---|---|
| 1. Collect | The collector reads text logs (sshd, sudo, su, PAM, nginx access and error); APORIA sends its own events | Collector run under real systemd: 50 events sent, 0 rejected; APORIA `final-demo` |
| 2. Ingest | `POST /api/v1/ingest/events` with an API key bound to an active source; per-event validation and `allowed_apps`; idempotent by fingerprint | Wrong key 401, right key accepted; 0 duplicates |
| 3. Detect | The engine normalises in memory and evaluates the rules on an interval (60 s in Compose; off by default elsewhere), on demand, or from the CLI | Four collector alerts appeared on the scheduled run without a manual trigger |
| 4. Alert | Detections become alerts with severity, MITRE mapping and a fingerprint that merges repeats | Seven alerts on the stack |
| 5. Correlate | An alert joins an incident only when it shares an IP or a non-generic account **and** falls in the time window; weak rules cannot start one | INC-0001 (APORIA, one account) and INC-0002 (collector, IP and account `demo`) |
| 6. Investigate | Assign, status (`open`, `investigating`, `contained`, `resolved`, `closed`), notes, priority, timeline | INC-0002 through the API; the APORIA lifecycle suite includes reopen |
| 7. Visualise | Dashboard and lists from the REST API; the live stream only tells the UI what to refetch | Dashboard values equal the API values |
| 8. Respond (simulated) | Playbooks produce simulated actions; nothing outside SOC-Lite changes | Not part of the Day 30 demonstration |

## 4. Why the design looks like this

- A modular monolith in one process keeps the system small and testable. Consequently the rate limiters, the
  lockout counters and the event bus are in memory: they reset on restart and cannot be shared by several
  workers ([ADR-0002](adr/0002-in-process-event-bus.md)).
- Response is simulated by design ([ADR-0003](adr/0003-simulated-response-only.md)).
- Correlation is deliberately conservative and advisory ([ADR-0018](adr/0018-incident-auto-grouping.md)); the
  UI says "review before acting".
- The collector uses only the standard library to keep installation to a wheel and a service unit.

## 5. What the architecture does not provide

No TLS termination, no backup or restore, no automated rollback, no horizontal scaling, no verified production
deployment, no collector for Windows or journald-only hosts, and no cross-account campaign correlation. See
[KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md). Day 29 and Day 30 verification of these statements is recorded in
[FINAL-SYSTEM-VERIFICATION-REPORT.md](FINAL-SYSTEM-VERIFICATION-REPORT.md).
