# SOC-Lite

**SOC-Lite (Security Operations Center Lite)** is a security event monitoring, threat detection and
simulated incident response platform built with **Python FastAPI**, **React + TypeScript**,
**MongoDB** and **Scikit-learn**.

It ingests structured security events through an API-key-protected HTTP endpoint, detects threats with
22 rules (16 on by default; MITRE ATT&CK mapping for the generic authentication and web rules) plus
advisory machine-learning anomaly detection, turns detections into alerts, groups related alerts into
incidents, and shows everything on an analyst dashboard that updates live. Events come from a file
collector for Linux authentication and Nginx logs, or from any application that follows the
[integration contract](docs/ecommerce-integration-contract.md); the APORIA e-commerce storefront is the
first such application.

> ⚠️ **Learning and demonstration platform, not production-ready.** Response is **simulated only**: SOC-Lite
> never executes commands, blocks real IPs or disables real accounts
> ([ADR-0003](docs/adr/0003-simulated-response-only.md)). The Compose stack serves plain HTTP on
> `127.0.0.1`. Machine-learning figures come from **synthetic** data only, and ML alerts are advisory.

## Project status

Days 1 to 27 are merged. Built: backend core (MongoDB, rotating refresh tokens, RBAC, audit, API keys,
source registry), ingestion and search, the detection engine, alerts and incidents with automatic
grouping, simulated response playbooks, offline GeoIP rules (off by default), ML anomaly scoring, the
Linux authentication and Nginx collector, operator pages (Events, Rules, Sources, Audit, Administration),
the APORIA integration with its seven e-commerce rules, and validation by controlled attacks. See the
[roadmap](docs/roadmap.md) for the day-by-day record.

**Not built / known limits:** collection from journald or syslog over the network; a MITRE heatmap on the
dashboard; incident-level recommendations; correlation across different accounts and addresses; a
working dashboard time-range selector (the control is a disabled placeholder). The full list, with the
detection limitations, is in [detection-rules.md](docs/detection-rules.md) and
[alerts-and-incidents.md](docs/alerts-and-incidents.md).

## Features

| # | Feature | Status | Highlights |
|---|---|---|---|
| 1 | Event ingestion | ✅ | `POST /api/v1/ingest/events`, per-source API keys with allow-listed applications, batching, de-duplication ([api-reference.md](docs/api-reference.md)) |
| 2 | Collectors | 🟡 | One collector program: Linux authentication (sshd, sudo, su, PAM) and Nginx access/error logs; no journald or syslog ([collectors.md](docs/collectors.md)) |
| 3 | Detection engine | ✅ | 22 rules, 16 on by default; sliding windows, severity tiers, evidence and fingerprint de-duplication ([detection-rules.md](docs/detection-rules.md)) |
| 4 | E-commerce detections | ✅ | Seven rules for APORIA events: checkout, inventory, order-transition, admin-access, resource-probing and rate-limit abuse ([aporia-integration.md](docs/aporia-integration.md)) |
| 5 | Alerts | ✅ | Lifecycle, assignment, notes, history, evidence ([alerts-and-incidents.md](docs/alerts-and-incidents.md)) |
| 6 | Incidents | ✅ | Manual and automatic grouping with stored reasons, lifecycle open to closed, audit trail |
| 7 | Dashboard | 🟡 | Live KPIs, time series, top sources and users, recent alerts and incidents; no MITRE heatmap |
| 8 | Response (simulated) | ✅ | Playbooks with approval and step history; nothing leaves SOC-Lite |
| 9 | ML anomaly detection | ✅ | Isolation Forest, advisory alerts, feedback; synthetic evaluation only |
| 10 | Audit logging | ✅ | Append-only audit collection with an admin-only read API and Audit page |

Status: ✅ built · 🟡 partly built.

## Architecture

```mermaid
flowchart LR
    COL[Collector<br/>Linux auth, Nginx logs] -->|"POST /api/v1/ingest/events<br/>(X-API-Key)"| ING
    APP[External application<br/>for example APORIA] -->|"same endpoint"| ING
    ING[Authentication, validation,<br/>normalisation] --> DB[(MongoDB)]
    DB -->|scan| DET[Detection rules]
    DB -->|scan| ML[ML anomaly scoring<br/>advisory]
    DET --> ALR[Alerts]
    ML --> ALR
    ALR -->|correlation| INC[Incidents]
    ALR & INC --> DB
    API[REST API] <--> DB
    UI[React analyst dashboard] <-->|REST| API
    ING & ALR & INC -.->|invalidation hints| SSE[SSE stream]
    SSE -.-> UI
```

Detection is store-then-scan (a scheduled loop, `POST /api/v1/detection/run`, or the CLI), and the live
stream only tells the dashboard what to refetch. Full details and the Docker topology:
[docs/architecture.md](docs/architecture.md).

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | React, TypeScript, Vite, Tailwind CSS, Recharts, TanStack Query |
| Backend | Python, FastAPI, Pydantic v2, uv |
| Database | MongoDB (Docker Compose) |
| Detection / ML | Python rules engine, Scikit-learn |
| Auth | JWT access tokens + rotating refresh tokens, Argon2id, RBAC |
| Tooling | pytest, Vitest, ruff, mypy, ESLint, GitHub Actions, gitleaks |

## Documentation

| Topic | Link |
|---|---|
| Architecture (system, backend, frontend, data flow, infrastructure) | [docs/architecture.md](docs/architecture.md) |
| Setup (prerequisites, local development, Docker, troubleshooting) | [docs/setup.md](docs/setup.md) |
| API reference (every endpoint) and API conventions | [docs/api-reference.md](docs/api-reference.md), [docs/api.md](docs/api.md) |
| Collectors | [docs/collectors.md](docs/collectors.md) |
| Detection rules | [docs/detection-rules.md](docs/detection-rules.md) |
| Alerts and incidents | [docs/alerts-and-incidents.md](docs/alerts-and-incidents.md) |
| Security | [docs/security.md](docs/security.md) |
| Configuration reference | [docs/configuration.md](docs/configuration.md) |
| APORIA integration | [docs/aporia-integration.md](docs/aporia-integration.md), [contract](docs/ecommerce-integration-contract.md) |
| Testing | [docs/development.md](docs/development.md#testing), [setup.md §2.6](docs/setup.md#26-tests-lint-types-formatting) |
| Deployment (Docker Compose, limits of the deployment) | [docs/setup.md §3](docs/setup.md#3-docker-setup), [architecture.md §5](docs/architecture.md#5-infrastructure) |
| Database schema, MITRE mapping, frontend, ML, response | [database-schema](docs/database-schema.md), [mitre-attack](docs/mitre-attack.md), [frontend](docs/frontend.md), [ml-anomaly-detection](docs/ml-anomaly-detection.md), [response-playbooks](docs/response-playbooks.md) |
| Roadmap and decision records | [docs/roadmap.md](docs/roadmap.md), [docs/adr/](docs/adr/README.md) |
| All documents | [docs/README.md](docs/README.md) |

## Getting started

Prerequisites: Docker with Compose v2 (full stack), Python 3.12+ with `uv` and Node.js 22.22+
(native development).

```bash
cp .env.example .env              # then fill the blank secrets in .env (see comments there)
docker compose up --build         # UI at http://localhost:8080
```

Only the web UI is published, on `127.0.0.1`; MongoDB is never exposed to the host. Creating the first
administrator and an ingestion source, native development, and troubleshooting are in
[docs/setup.md](docs/setup.md); every setting is in [docs/configuration.md](docs/configuration.md); the
contribution workflow is in the [developer guide](docs/development.md).

## Contributing

Work happens on feature branches with [Conventional Commits](https://www.conventionalcommits.org/)
and pull requests. See the [developer guide](docs/development.md).

## License

[MIT](LICENSE)
