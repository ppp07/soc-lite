# Roadmap

> Status: **Days 1 to 13 were reconciled with the repository at `c07c301` (2026-12-06); Days 14 to 27 are summarised from the merged pull requests in [Later milestones](#later-milestones-days-14-to-27), with the technical detail in the documents they link.** The original
> 30-day plan numbered work differently from how it was built, so this document uses the **build-log
> day numbers** (one day = one branch = one pull request into `main`) and records what actually
> exists. Where the old plan and the code disagreed, the code won. Nothing is merged without the
> project owner's approval, and every milestone ships with tests and documentation.

Legend: ☑ merged · ◐ partly built · ☐ not started

## Vision

SOC-Lite stays **application-independent**: it ingests structured security events from any source
through one contract (`POST /api/v1/ingest/events`, API-key authenticated).

1. **Make the core platform able to collect and monitor genuine system logs**, starting with Linux
   authentication logs, then Nginx (Days 12–13), and give operators the screens they need to run it
   (Day 14).
2. **Strengthen the core** with richer detection, incident auto-grouping, simulated response,
   hardening and an end-to-end checkpoint on real logs (Days 15–19).
3. **Build a separate e-commerce website as the first dedicated application integration**, tracking
   registration, login, product browsing, cart changes, checkout, orders and sandbox payment events,
   then simulate controlled attacks against our own sandbox and validate the whole
   event → alert → incident workflow (Days 20–27).
4. **Release** (Days 28–30).

Automated response remains **simulated only** ([ADR-0003](adr/0003-simulated-response-only.md)); ML
remains advisory and its evaluation figures come from synthetic data only. Attack simulation is
only ever pointed at systems we own and run in a sandbox.

## What is built (Days 1–13)

| Day | Branch (PR) | What shipped | Status |
|---|---|---|---|
| 1 | `docs/architecture` (#1) | Architecture, schema, API, security, MITRE and frontend design docs; ADRs; PR template | ☑ |
| 2 | `chore/backend-scaffold` (#2) | FastAPI app factory, settings, structured logging, problem+json errors, health probes, pytest/ruff/mypy/uv | ☑ |
| 3 | `feat/frontend-foundation` (#3) | React + TypeScript + Vite + Tailwind shell, routing, design system, API client | ☑ |
| 4 | `chore/docker-ci` (#4) | Docker Compose (MongoDB with auth, internal network), GitHub Actions CI (backend, frontend, Docker, gitleaks), Dependabot | ☑ (branch protection on `main` was **never enabled**; see Housekeeping) |
| 5 | `feat/backend-core` (#11) | MongoDB client and index bootstrap, users, Argon2id, JWT, RBAC, audit, API keys, event ingestion and search ([ADR-0008](adr/0008-day5-backend-core-decisions.md)) | ☑ |
| 6 | `feat/detection-engine` (#12) | Rule interface, seven rules, per-rule configuration, MITRE mapping, alert persistence and deduplication ([ADR-0009](adr/0009-day6-detection-engine.md)) | ☑ |
| 7 | `feat/incident-management` (#13), `feat/user-email-update` (#26), `feat/cli-admin-password-reset` (#27) | Alert lifecycle, assignment, notes and history; incidents with timeline and manual alert linking; Alerts and Incidents pages; audited email change; admin password recovery CLI ([ADR-0010](adr/0010-day7-alert-and-incident-management.md)) | ☑ |
| 8 | `feat/realtime-dashboard` (#28) | Live dashboard (KPIs, time series, top-N), persistent sign-in with silent refresh, rotating refresh tokens ([ADR-0011](adr/0011-refresh-token-implementation.md)), **Server-Sent Events** invalidation ([ADR-0012](adr/0012-realtime-sse-invalidation.md)), source registry with per-source keys | ☑ |
| 9 | `feat/day-9-ml-anomaly-detection` (#29) | Isolation Forest scoring with a verified model registry, `source=ml` alerts, analyst feedback, synthetic evaluation, ML page; single `/login` page and route guard ([ADR-0006](adr/0006-isolation-forest-anomaly-detection.md)) | ☑ |
| 10 | `feat/day-10-detection-intelligence` (#30) | Long-horizon authentication rules (slow brute force, password spray, distributed brute force; off by default; [ADR-0013](adr/0013-long-horizon-authentication-rules.md)), ATT&CK evaluation, ML evaluation v2 with drift and stability analysis (synthetic) | ☑ |
| 11 | `feat/day-11-detection-reliability` (#31) | Version-based compare-and-set alert merging, honest failure reporting (audit, logs, CLI exit codes), overlap validation, ML explanation consistency and atomic run startup. See [day11-reliability.md](day11-reliability.md) | ☑ |
| 12 | `feat/day-12-linux-collector` (#33) | Separate `collector/` package: sshd, sudo and PAM parsers, event mapping, tailer with rotation and crash-safe checkpoints, HTTPS sender with retries, `run`/`status` commands, CI job, and a Docker lab validated on Ubuntu 24.04 and Rocky Linux 9 and 8 ([ADR-0014](adr/0014-linux-collector.md), [lab report](day12-collector-lab.md)). Known gaps: su on RHEL, aborted sudo prompts | ☑ |
| 13 | `feat/day-13-nginx-collector` (#40) | Nginx access and error log collection on the Day 12 framework: parsers with redaction and bounded fields, `nginx_access` and `nginx_error` sources, three web rules (`web.suspicious_requests`, `web.not_found_scan`, `web.server_errors`, the last off by default; MITRE T1190, T1595.002, T1595.003), and a Docker lab on Ubuntu 24.04 / nginx 1.24.0 and Rocky Linux 9 / nginx 1.20.1 covering rotation, recovery, TLS failures, least privilege and threshold evidence ([ADR-0015](adr/0015-nginx-collector.md), [lab report](day13-nginx-lab.md)). **Known limitations:** thresholds are provisional (`web.not_found_scan` flags a broken-asset page and a stale-sitemap crawler, misses a 9-path scan and a slow scan); distributed probing is not correlated and was not exercised; successful requests are not emitted by default; two `logrotate` runs while the collector is down skip intermediate rotated files (Day 12 tailer, reported as a gap); nginx truncates error-log lines at 2048 bytes; Mongo-backed contract tests run in CI only | ☑ |

### Old plan items that are already covered

| Old plan item | Reality |
|---|---|
| Rotating refresh tokens, silent refresh, protected routes | Done (Days 8–9) |
| Alert dedup, lifecycle, API and UI | Done (Days 6–7). Multi-selecting alerts to create an incident exists in the UI; bulk workflow actions (acknowledge, assign or change status for many alerts at once) have no API or UI and are not built |
| Brute force: classic, spraying, distributed | Done (Days 6 and 10) |
| Success-after-failures, unusual source IP | Done (Day 6) |
| Realtime | Done as **SSE**, not WebSocket (Day 8) |
| Live dashboard | Done (Day 8); the MITRE heatmap and live feed panels are not |
| ML anomaly detection | Done (Day 9); drift analysis is evaluation-only, and scheduled retraining and per-user/host entities are not built |

## Later milestones (Days 14 to 27)

Merged into `main` (pull request numbers from the repository history). The pre-Day-14 tables below keep their original
wording; where they say a feature is "not built", check this list first.

| Day | PR | What shipped | Documentation |
|---|---|---|---|
| 14 | #41 | Operator visibility: live Events, Rules, Sources, Administration and Audit pages, `GET /audit` | [day14-operator-visibility.md](day14-operator-visibility.md) |
| 15 | #42 | Offline GeoIP and two suspicious-login rules (off by default) | [geoip-and-suspicious-login.md](geoip-and-suspicious-login.md) |
| 16 | #44 | Incident auto-grouping with stored reasons | [alerts-and-incidents.md](alerts-and-incidents.md), [ADR-0018](adr/0018-incident-auto-grouping.md) |
| 17 | #45 | Simulated response playbooks | [response-playbooks.md](response-playbooks.md) |
| 18 | #46 | System hardening and validation | [day18-hardening-report.md](day18-hardening-report.md) |
| 19 | #47 | Real-system demonstration (sshd, sudo, nginx, collector) | [day19-demonstration-report.md](day19-demonstration-report.md) |
| 20 | #48 | E-commerce integration contract | [ecommerce-integration-contract.md](ecommerce-integration-contract.md) |
| 24 | #49 | Seven e-commerce detection rules | [ecommerce-detection-coverage.md](ecommerce-detection-coverage.md) |
| 26 | #50 | Incident lifecycle validation changes | [alerts-and-incidents.md](alerts-and-incidents.md) |
| 29 | #52 | Compose CORS default fix, systemd validation in a container, release documents | [DAY-29-FINAL-TESTING-REPORT.md](DAY-29-FINAL-TESTING-REPORT.md) |
| 30 | (local branch) | Final regression, real-stack demonstration, final documents and evidence; not pushed or merged | [FINAL-SYSTEM-VERIFICATION-REPORT.md](FINAL-SYSTEM-VERIFICATION-REPORT.md) |

Days 21 to 23, 25 and 27 were mostly in the APORIA repository (sender, integration, attack simulation and final
validation); see [aporia-integration.md](aporia-integration.md). Day 28 is this documentation set
([README.md](README.md)).

## What is not built (verified against the code)

| Area | State |
|---|---|
| **Log collectors and parsers** | Day 12 and Day 13 (both merged) provide a file collector (`collector/`) for Linux authentication logs and Nginx access and error logs. Nothing yet reads journald or syslog over the network; the `syslog_forwarder` source kind is still a label |
| **Raw-line parsing / normalization** | Linux auth lines are parsed by the Day 12 collector, outside the backend. The rule-facing normaliser still reads only structured events; Nginx lines are parsed by the Day 13 collector too, and the normaliser gained `http_method`, `http_path` and `user_agent` for three `web.*` rules |
| **Geo enrichment and geographic rules** | Day 15: offline GeoIP lookup from an operator-supplied MMDB file (nothing bundled or downloaded, no lookup service) and two **disabled-by-default** rules, `auth.new_country_login` and `auth.impossible_travel` ([ADR-0017](adr/0017-geoip-and-suspicious-login.md)). Off-hours detection is deliberately not built (no time-zone data). Thresholds are untuned reasoning, not measured |
| **Incident auto-grouping** | Day 16: related alerts (shared IP or non-generic account, close in time) are grouped into incidents with stored reasons, an analyst override and reopen-on-recurrence ([ADR-0018](adr/0018-incident-auto-grouping.md)). Off in code, on in Compose. Defaults untuned. MTTA is not computed (MTTR appears on the dashboard when data exists) |
| **Response playbooks** | Day 17: simulated only ([ADR-0019](adr/0019-simulated-response-playbooks.md)). Five closed actions, an approval lifecycle (four-eyes), immutable execution snapshots, a Response page, a playbook editor and an incident response card. Nothing leaves SOC-Lite. No scheduled or automatic triggers, no revert, no retention policy |
| **Attack simulator** | Not built as designed in [simulation.md](simulation.md). Only the ML synthetic generators and a detection benchmark corpus exist |
| **Operator UI** | Events, Rules, Sources, Administration and Audit pages are live (Day 14). Remaining gaps are listed in [day14-operator-visibility.md](day14-operator-visibility.md) |
| **Hardening** | Day 18 ran a focused security review, Docker resilience checks, scenario and performance baselines and a browser pass; findings and limits are in [day18-hardening-report.md](day18-hardening-report.md). Still open: no HSTS/TLS guidance, no branch protection, audit records are not tamper-evident against a compromised database credential |
| **End-to-end tests** | Day 18 added a real-pipeline test (collector output through ingestion, detection, GeoIP, alerts, correlation, incident, simulated playbook and audit), a labelled detection-scenario test, a Docker resilience script and a performance baseline script. Browser checks were run by hand with `playwright-cli`; there is no automated browser suite. Day 19 added a repeatable real-system lab (`python -m tests.lab.day19`): real sshd, sudo and nginx through the real collector to the real backend, scenarios A to F and a scripted browser walkthrough ([guide](day19-demonstration-guide.md), [report](day19-demonstration-report.md)); lab evidence only, not production readiness |
| **External application integration contract** | Day 20: [ecommerce-integration-contract.md](ecommerce-integration-contract.md) documents how an external web application sends events through the existing `POST /ingest/events` (key, fields, idempotency, retry, privacy) with thirteen e-commerce examples, checked by `test_ecommerce_contract.py`. Documentation and tests only: no API change, no new rules. The e-commerce application itself is a separate repository, planned for Day 21 |
| **Installation / deployment docs** | The README quick start and the developer guide only; no deployment, backup or upgrade guide |
| **ML run outcome in the audit trail** | The `ml.run` audit record is written when a run is accepted and never updated with the outcome |

## Housekeeping (owner decisions, none done yet)

- Enable branch protection on `main` (the Day 4 plan said to, once CI passed).
- Triage the open Dependabot PRs (#5–#10: Python 3.15 base image, Node 26, TypeScript 7, ESLint 10 and
  related types). Several are major versions and need testing, not blind merging.
- Delete local branches whose remote has been merged and removed.
- Backend CI is slowing down. GitHub Actions job durations for the backend job were 4 to 7 minutes on the Day 8 and Day 9 runs and 13, 14 and 15 minutes on the three latest successful runs (Day 10 and Day 11 branches and `main`), against a 20-minute limit (historical observations, not a guarantee). Speed up the slowest tests before adding many more.

## Plan: Days 12–30

Days after 12 are provisional and will be re-checked against the code and reviewed at each milestone.

### Phase A: collect and operate on genuine logs

| Day | Milestone | Notes |
|---|---|---|
| 12 | **Collection foundation and Linux authentication logs** | A separate collector package in this repository, run as an independent process and decoupled from FastAPI. Parses sshd, sudo and PAM lines into the existing event contract, tails files with rotation handling and checkpoints, sends batches with fingerprints, counts parse failures. Validated against real sshd output from a throwaway container. Includes the event-schema conventions below |
| 13 | **Nginx collection** | Access and error log parser and tailer on the same framework; three web rules (`web.suspicious_requests`, `web.not_found_scan`, `web.server_errors`, the last off by default). **Done** (merged, #40); limitations are listed in the built table above: [ADR-0015](adr/0015-nginx-collector.md), [lab report](day13-nginx-lab.md) |
| 14 | **Operator visibility** | A real Events page; Sources, Rules and Admin UI on the existing APIs; audit read API and Audit page. **Complete** (Stages 0 to 6, pending owner review and merge). Backend: audit read API, event filters, rule `params_schema`, `allowed_apps` fix, measured indexes, contract tests, a full role inventory of every API route. Frontend: Events, Rules, Sources, Administration and Audit pages, each with a Chromium smoke test, and a final cross-page review (accessibility with axe, mobile, error and empty states, secrets, attacker-controlled content). All known limitations are kept in [day14-operator-visibility.md](day14-operator-visibility.md) (Stages 4 to 6). Design: [ADR-0016](adr/0016-operator-visibility.md); findings and measurements: [day14-operator-visibility.md](day14-operator-visibility.md) |

### Phase B: strengthen the core

| Day | Milestone | Notes |
|---|---|---|
| 15 | **Suspicious-login detection** | GeoIP enrichment from a local MMDB database, new-country and impossible-travel rules with failure-context escalation. Branch `feat/day-15-geoip-suspicious-login`; design and limits in [ADR-0017](adr/0017-geoip-and-suspicious-login.md) and [geoip-and-suspicious-login.md](geoip-and-suspicious-login.md). Off-hours deferred |
| 16 | **Incident auto-grouping** | Explainable grouping by shared entity and time window, reopen policy, analyst override, Incidents page reasons and filters. Branch `feat/day-16-incident-auto-grouping`; [ADR-0018](adr/0018-incident-auto-grouping.md) |
| 17 | **Simulated response** | Playbooks, approval, run, history, UI; every action simulated and contained in SOC-Lite. Branch `feat/day-17-simulated-response-playbooks`; [ADR-0019](adr/0019-simulated-response-playbooks.md) and [response-playbooks.md](response-playbooks.md). Revert and a simulated blocklist were dropped (nothing real is changed) |
| 18 | **Hardening and quality** | Security test pass, TLS/HSTS guidance, Dependabot triage, browser end-to-end tests, ML run outcome audit record, CI speed-up |
| 19 | **Core checkpoint** | Real sshd and nginx containers to collectors to alerts to an incident, with controlled attacks against our own sandbox targets only; installation and deployment documentation |

### Phase C: first dedicated application integration

| Day | Milestone | Notes |
|---|---|---|
| 20 | **E-commerce contract and decisions** | An ADR for the application event contract (registration, login, browsing, cart, checkout, orders, sandbox payment) and the integration shape. Repository and technology stack are decided here, not before. The shop must remain a separate application |
| 21–24 | **E-commerce site** | A separate application with sandbox payments, instrumented with the contract |
| 25–26 | **Application-level detection and scenarios** | Credential stuffing, account takeover, card testing, coupon abuse, scraping; a controlled attack simulator |
| 27 | **Full validation** | Event to alert to incident across the shop, shown on the dashboard |

### Phase D: release

| Day | Milestone | Notes |
|---|---|---|
| 28–30 | **Release** | Documentation, screenshots, demo script, final API docs, `v1.0.0` tag |

## Event schema and the Day 12 conventions (backward compatible)

The event contract today: `category` is one of `authentication`, `network`, `web`, `process`, `file`,
`system`, `other`; `outcome` is `success`, `failure` or `unknown`; `action` and `source_app` are
lowercase identifiers; `source_ip` and `severity` are required; there are no first-class user or host
fields. Rules read `metadata.username` and `metadata.status_code` by documented convention. Day 12
proposes conventions first and schema changes only if they prove necessary (see the Day 12 proposal).

## Cross-cutting (every PR)

- Unit tests for new logic; integration tests for new endpoints.
- Audit events for any new security-relevant action.
- Docs updated alongside code.
- No secrets, credentials or `.env` files committed.
