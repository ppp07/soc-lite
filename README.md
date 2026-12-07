# SOC-Lite

**SOC-Lite (Security Operations Center Lite)** is a real-time security event monitoring,
threat detection and simulated incident response platform built with **Python FastAPI**,
**React + TypeScript**, **MongoDB** and **Scikit-learn**.

It ingests structured security events through an API-key-protected HTTP endpoint, detects
threats with MITRE ATT&CK-mapped rules and advisory machine-learning anomaly detection, manages
alerts and incidents, and shows them on a SOC dashboard that updates live. Simulated automated
response playbooks are planned.

> ⚠️ **Learning and demonstration platform, not production-ready.** Automated response is
> **simulated only**: it will never execute commands, block real IPs or disable real accounts
> ([ADR-0003](docs/adr/0003-simulated-response-only.md)). Machine-learning evaluation figures in
> this repository come from **synthetic** data only, and ML alerts are advisory. SOC-Lite has no
> log collectors yet: events must be sent to the ingest API as structured JSON.

## Project status

🚧 **In development. Through build-log Day 11 (merged):** backend core (MongoDB, auth with rotating
refresh tokens, RBAC, audit, API keys, source registry, event ingestion and search), a 10-rule
detection engine with MITRE ATT&CK mapping, Isolation Forest anomaly scoring, alert and incident
management, a live dashboard with Server-Sent Events updates, and Alerts, Incidents, ML and
Dashboard pages.

**Day 15 branch (in progress):** offline GeoIP and two experimental suspicious-login rules (new country, impossible travel), disabled by default; see [ADR-0017](docs/adr/0017-geoip-and-suspicious-login.md) and [docs/geoip-and-suspicious-login.md](docs/geoip-and-suspicious-login.md).

**Day 17 branch (in progress):** simulated incident response playbooks with analyst approval, step history and an incident response card. Every action is a simulation contained in SOC-Lite; see [ADR-0019](docs/adr/0019-simulated-response-playbooks.md) and [docs/response-playbooks.md](docs/response-playbooks.md).

**Day 16 branch (in progress):** automatic incident grouping with stored, explainable reasons and an analyst override; see [ADR-0018](docs/adr/0018-incident-auto-grouping.md).

**Merged on Day 14:** operator visibility. Live Events, Rules, Sources, Administration and Audit pages, an admin-only audit read API (`GET /audit`), event filters and rule parameter forms generated from the server's schema; see [day14-operator-visibility.md](docs/day14-operator-visibility.md).

**Built, pending merge:** a separate collector reads Linux authentication logs (Day 12) and Nginx access and
error logs (Day 13; [lab report](docs/day13-nginx-lab.md)).

**Not built yet:** syslog and journald collection,
GeoIP and geographic rules, incident auto-grouping, response playbooks and the attack simulator.
Track progress in the [roadmap](docs/roadmap.md).

## Features

Status: ✅ built · 🟡 partly built · ⏳ planned.

| # | Feature | Status | Highlights |
|---|---|---|---|
| 1 | Log collection | 🟡 | HTTP ingest with API keys and per-source keys is built; a file collector for Linux auth and Nginx logs exists in `collector/` (Days 12–13); syslog and journald are not built |
| 2 | Parsing & normalization | 🟡 | Structured JSON is validated into a common event schema; raw SSH/auth and Nginx lines are parsed by the collector, outside the backend |
| 3 | Threat detection engine | ✅ | 13 rules (9 on by default) with **MITRE ATT&CK** mapping, scan-based with fingerprint de-duplication |
| 4 | Suspicious login detection | 🟡 | Success-after-failures and unusual source IP are built; impossible travel, new country and off-hours need GeoIP (planned) |
| 5 | Brute-force detection | ✅ | Classic, slow, password spraying and distributed (the three long-horizon rules are off by default) |
| 6 | Alert management | ✅ | Dedup, lifecycle, assignment, notes, evidence |
| 7 | SOC dashboard | 🟡 | Live KPIs, time series and top-N over real data via SSE; MITRE heatmap and live feed panel are planned |
| 8 | Incident tracking | 🟡 | Manual alert linking, timeline and MTTR; automatic grouping and MTTA are planned |
| 9 | Automated response (simulated) | ⏳ | Playbooks, approval, dry-run, revert, simulated blocklist |
| 10 | ML anomaly detection | ✅ | Isolation Forest, verified model registry, advisory `source=ml` alerts, feedback; evaluated on synthetic data only |
| + | Audit logging | 🟡 | Security-relevant actions are written to an append-only collection; a read API and Audit page are planned |

## Architecture

```mermaid
flowchart LR
    SRC[Event sources<br/>any application or script<br/>collectors are planned] -->|"POST /ingest/events<br/>(API key, JSON)"| ING[Ingestion & validation]
    ING --> DB[(MongoDB)]
    DB -->|scan| DET[Detection rules<br/>MITRE ATT&CK]
    DB -->|scan| ML[ML anomaly detection<br/>advisory]
    DET --> ALR[Alerts]
    ML --> ALR
    ALR -->|manual linking by analysts| INC[Incidents]
    ALR & INC --> DB
    API[REST API] <--> DB
    UI[React SOC dashboard] <-->|REST| API
    ING & ALR & INC -.->|invalidation hints| SSE[SSE stream]
    SSE -.-> UI
```

Detection is **store-then-scan** (interval loop, API or CLI), and the live stream only tells the
dashboard what to refetch. Log collectors, GeoIP enrichment, incident auto-grouping and simulated
response are planned and not in the diagram because they do not exist yet.

Full details: [docs/architecture.md](docs/architecture.md).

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
| Architecture & modules | [docs/architecture.md](docs/architecture.md) |
| Database schema | [docs/database-schema.md](docs/database-schema.md) |
| API design | [docs/api.md](docs/api.md) |
| Security architecture & audit logging | [docs/security.md](docs/security.md) |
| MITRE ATT&CK mapping | [docs/mitre-attack.md](docs/mitre-attack.md) |
| Simulated data & attack scenarios (partly planned) | [docs/simulation.md](docs/simulation.md) |
| Dashboard design | [docs/frontend.md](docs/frontend.md) |
| Developer guide | [docs/development.md](docs/development.md) |
| Roadmap | [docs/roadmap.md](docs/roadmap.md) |
| Decision records | [docs/adr/](docs/adr/README.md) |

## Getting started

Prerequisites: Docker with Compose v2 (full stack), Python 3.12+ with `uv` and Node.js 22.22+
(native development).

```bash
cp .env.example .env              # then fill the blank secrets in .env (see comments there)
docker compose up --build         # UI at http://localhost:8080
```

Only the web UI is published, on `127.0.0.1`; MongoDB is never exposed to the host. Native
development commands, Docker details and troubleshooting are in the
[developer guide](docs/development.md).

## Contributing

Work happens on feature branches with [Conventional Commits](https://www.conventionalcommits.org/)
and pull requests. See the [developer guide](docs/development.md).

## License

[MIT](LICENSE)
