# 30-Day Roadmap

Each row is one branch and one pull request into `main`. Nothing is merged without
the project owner's approval. Every milestone ships with tests and docs updates.

Legend: ☐ planned · ◐ in progress (implemented, awaiting merge) · ☑ merged

## Week 1: Foundation

| Day | Branch | Deliverable | Status |
|---|---|---|---|
| 1 | `docs/architecture` | Architecture, schema, API, security, MITRE, simulation, frontend docs; ADRs; README; PR template; `.gitignore` hardening; repo description | ◐ |
| 2 | `chore/backend-scaffold` | FastAPI app factory, settings, structured logging, problem+json errors, `/health`, pytest, ruff, mypy, uv | ◐ |
| 3 | `feat/frontend-foundation` | Vite + React + TS + Tailwind design tokens (light editorial theme), routing, layout shell, base UI, API client (React Query + Zod), sample-data dashboard, ESLint/Prettier, Vitest | ◐ |
| 4 | `chore/docker-ci` | docker-compose (Mongo with auth), GitHub Actions CI, gitleaks, pip-audit, npm audit, Dependabot; **enable branch protection once CI passes** | ◐ |
| 5 | `feat/backend-core` | Mongo client (PyMongo async), index bootstrap, test fixtures, users, Argon2id, JWT, RBAC, basic audit, API-key ingestion, event storage and search (see [ADR-0008](adr/0008-day5-backend-core-decisions.md)) | ◐ |
| 6–7 | `feat/auth` | Rotating refresh tokens, logout, audit read API (the rest of the original scope shipped on Day 5) | ☐ |

## Week 2: Data pipeline

| Day | Branch | Deliverable | Status |
|---|---|---|---|
| 8 | `feat/frontend-auth` | Login page, in-memory token, silent refresh, protected routes | ◐ (sign-in form and in-memory token delivered with Day 7 for the Alerts/Incidents pages; silent refresh needs the backend refresh endpoint, and the other routes are not gated yet) |
| 9–10 | `feat/simulator` | Seeded baseline + attack scenarios, datasets, CLI | ☐ |
| 11 | `feat/ingestion` | HTTP ingest (API keys), event bus, file + syslog collectors | ☐ |
| 12–13 | `feat/parsing` | Parsers, normalizer, geo enrichment, parse-failure handling | ☐ |
| 14 | `feat/events-api` | Event search API + Events page | ☐ |

## Week 3: Detection, alerts and incidents

| Day | Branch | Deliverable | Status |
|---|---|---|---|
| 15–16 | `feat/detection-engine` | Rule interface, sliding windows, rule config, **MITRE mapping module** | ✔ (built as Day 6 of the build log, with seven rules and alert persistence; [ADR-0009](adr/0009-day6-detection-engine.md)) |
| 17 | `feat/brute-force-rules` | Classic, spraying, distributed (T1110.x) | ☐ |
| 18 | `feat/suspicious-login-rules` | Impossible travel, new country, off-hours, success-after-failures (T1078) | ☐ |
| 19–20 | `feat/alerts` | Dedup, lifecycle, API, Alerts UI with severity + MITRE badges | ✔ (dedup Day 6; lifecycle, API and Alerts UI built as Day 7 of the build log; bulk actions not done; [ADR-0010](adr/0010-day7-alert-and-incident-management.md)) |
| 21 | `feat/incidents` | Incident API, auto-grouping, timeline, Incidents UI | ◐ (API, timeline and UI built as Day 7 of the build log; **auto-grouping not done**) |

## Week 4: Dashboard, response, ML, finish

| Day | Branch | Deliverable | Status |
|---|---|---|---|
| 22 | `feat/realtime` | WebSocket tickets, topic fan-out, `useRealtime` hook | ☐ |
| 23–24 | `feat/dashboard` | Aggregations + live SOC dashboard replacing Day 3 sample data (KPIs, charts, MITRE heatmap, live feed) | ☐ |
| 25–26 | `feat/response` | Playbooks, simulated actions, approval/revert, blocklist, safety tests | ☐ |
| 27–28 (done Day 9) | `feat/day-9-ml-anomaly-detection` | Features, IsolationForest, verified registry, background scoring, `source=ml` alerts, feedback, synthetic evaluation, ML page. Advisory only; synthetic metrics only. Also: centralized `/login` page and route guards. Open: drift monitoring, scheduled retraining, per-user/host entities, audit event for integrity failures | ☑ |
| 29 | `chore/hardening` | Security headers, audit UI, end-to-end scenario tests, security test pass | ☐ |
| 30 | `docs/release-v1` | Installation guide, screenshots, demo script, final API docs, `v1.0.0` tag | ☐ |

## Cross-cutting (every PR)

- Unit tests for new logic; integration tests for new endpoints.
- Audit events for any new security-relevant action.
- Docs updated alongside code.
- No secrets, credentials or `.env` files committed.
