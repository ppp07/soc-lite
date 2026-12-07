# Day 18: system hardening and end-to-end validation

Day 18 is a hardening milestone. No feature was added, no detection threshold was changed, collector
behaviour was not changed, and no security control was weakened to make a test pass. Everything that
could write data ran against throwaway infrastructure: a throwaway MongoDB on port 27018, a separate
Compose project (`soclite-d18`, its own env file, image tags and port 18080), and the collector's
labelled Docker lab. The running `soc-lite` stack on port 8080 and its volumes were not touched.

All figures below were measured in this session on one developer laptop (Docker VM with about 3.8 GiB of
memory). They are baselines for this machine and these data shapes, not capacity claims or targets.

## 1. Repository state

PRs #41, #42, #44 and #45 are merged. **PR #43 (Dependabot, python minor/patch bumps of `fastapi`,
`pydantic-settings` and `httpx2`, lockfile only) is still open**, not merged. Its backend, Docker,
frontend and gitleaks checks pass; its Collector check failed on one stop-signal timing test
(`tests/process/test_run_process.py::test_a_second_signal_during_a_request_exits_143_without_committing`).
The PR does not touch the collector, and the same family of stop-signal tests failed intermittently on
`main` after PR #44 and on the Day 17 PR (attempt 2 was killed with SIGTERM, exit 143). It looks like a
flaky timing test, but that has not been proven. It deserves a separate investigation.

## 2. Test results

| Suite | Result |
|---|---|
| Backend (pytest, throwaway Mongo) | 1706 passed; ruff and mypy clean (254 files) |
| Collector (unit, process, contract against real backend code + Mongo, `SOC_CONTRACT_REQUIRED=1`) | 1285 passed (including the 2 new e2e tests), 132 skipped (labs, opt-in); ruff, format and mypy clean |
| Collector lab, Day 12 (`-m lab`) | 56 passed. One teardown error, see below |
| Collector lab, Day 13 nginx (`SOC_LAB_LABEL_VALUE=collector-day13`) | 76 passed, isolation check clean |
| Frontend | vitest 762 passed (50 files); eslint, `tsc -b`, production build clean |
| Docker resilience (`scripts/docker-resilience.sh`) | 29 passed, 0 failed |
| Detection scenarios (`test_detection_scenarios.py`) | 1 test, see section 4 |
| End-to-end pipeline (`collector/tests/contract/test_e2e_pipeline.py`) | 2 passed |

The Day 12 lab teardown error (`NON-LAB RESOURCES CHANGED: container 'soclite-d18-frontend-1'`) was caused
by this session recreating the disposable frontend container while the lab was running. The lab's
isolation guard did what it is built to do. No `soc-lite-*` container was flagged, and all 56 lab tests
passed. Not a collector defect.

Platform limit: the collector labs run Linux containers inside Docker Desktop's VM on macOS. Behaviour
of real hosts (systemd journald, SELinux policies on a hardened Rocky, kernel inotify limits) is only
approximated.

## 3. End-to-end pipeline

`collector/tests/contract/test_e2e_pipeline.py` drives real collector code (the auth and nginx parsers
and the delivery harness) into the real backend ASGI app and a real MongoDB, with nothing mocked between
the log line and the audit record: collector, ingestion, normalization, detection, GeoIP, alerts,
correlation, incident, simulated playbook (request, approve by a second admin, run), incident history and
audit. It checks duplicate delivery adds nothing, the GeoIP rules fire with the synthetic MMDB
and are reported as skipped without one, benign actors raise nothing, and every response action carries
`simulated: true` and `real_world_effect: "none"`.

## 4. Detection scenarios (controlled dataset only)

`backend/tests/integration/test_detection_scenarios.py` labels 15 scenarios **before** the run, runs
all rules at their **default** parameters, and attributes each alert to its actor.

| Outcome | Count |
|---|---|
| True positive (hostile, expected alert raised) | 7 |
| False negative | 3, all designed misses (below) |
| False positive | 0 |
| True negative (benign, nothing raised) | 5 |

Caught: repeated failed logins, brute force then success, new-country login, impossible travel,
suspicious HTTP requests, 404 scan across 30 paths, server-error flood (rule enabled for the test; it is
off by default, as are the two geo rules).

Designed misses, all documented limits and not bugs: only two suspicious requests (rule needs 3), a nine-path
404 scan (`min_distinct_paths` is 10), and four failed logins then stopping (below the repeated-failure
threshold). An attacker who stays under a threshold is not caught by that rule. Benign cases that stayed
quiet: ordinary logins, three typos then success, normal browsing, one broken asset requested 60 times, two
stray 5xx responses.

These are 15 scenarios written by the project's authors. They say nothing about real-world accuracy.
Nothing was tuned to improve them. Two of my first drafts of attacker scenarios "failed" because I
under-built them (too few requests, logins too far apart); those were fixed in the scenario, not in the
rules. `new_country` also needs about six days of history to fire. The ML scenario was not re-measured
on Day 18; ML numbers remain advisory and come from synthetic data
([ml-anomaly-detection.md](ml-anomaly-detection.md)).

## 5. Collector, incident and response reliability

Collector: the existing suites and labs cover restart and recovery, rotation, checkpoint integrity, backend
outage, retry and backpressure, duplicate delivery, TLS failure, invalid and oversized lines, graceful
shutdown and least privilege; all passed. No collector behaviour or threshold was changed.

Incidents and response: the Day 16 and Day 17 suites already cover every item requested (creation and dedup,
concurrent correlation, reopen and closed behaviour, analyst overrides, approve/reject races, self-approval
restriction, duplicate-execution prevention, cancellation, stale-run recovery, step history, audit
consistency). I found no gap, so no redundant tests were added. All actions remain simulated.

## Security findings

A read-only review plus runtime checks. **No Critical and no High findings.**

| ID | Severity | Finding | Status |
|---|---|---|---|
| M-1 | Medium | The backend was on the non-internal `web` network and had a route to the internet although it never calls out | **Fixed**: backend is on internal `data` and `app` only; verified live (connections to 1.1.1.1 and 8.8.8.8 fail) |
| L-1 | Low | nginx `/api/`, `/health` and the SSE route sent no security headers or `Cache-Control: no-store` | **Fixed**; verified live, exactly one `Cache-Control` header |
| L-5a | Low | Audit write-time sanitizer filtered only top-level keys (read-time redaction was already recursive) | **Fixed** with unit tests (recursive, depth-bounded) |
| F-1 | Low | A small font was inlined as a `data:` URI and blocked by CSP `font-src 'self'`, so it silently never loaded | **Fixed** (fonts are never inlined; CSP unchanged) with a test; found in the browser pass |
| L-2 | Low | Default `SOC_TRUSTED_PROXIES` trusts all RFC 1918 ranges, so a host that can reach the backend can forge `X-Forwarded-For` | Documented. Exposure is smaller now: only the frontend shares the internal `app` network |
| L-3 | Low | The app's database user has `readWrite` on `audit_logs`, so the "append-only" audit claim holds only in code | Documented limitation |
| L-4 | Low | Audit writes are best effort and swallowed on failure | Documented (ADR-0010, ADR-0016) |
| L-5b | Low | Audit has no retention; a login username typed on failure is stored raw (truncated to 64) | Documented |
| L-6 | Low | Client-chosen `X-Request-ID` appears in logs and audit and is not unique | Documented, no injection risk |
| L-7 | Low | Admin password reset needs no current password or step-up | Documented design point |
| L-8 | Low | CSP allows `style-src 'unsafe-inline'`; no HSTS or TLS | Documented |
| I-1 | Info | Compose defaults to `SOC_ENVIRONMENT=development` (production guards off by default) | Documented |
| I-2 | Info | Image tags are not pinned by digest | Open |
| I-3 | Info | The mongo service is not read-only and adds five capabilities (needed by its entrypoint); internal network only | Accepted |
| I-4 | Info | The in-memory rate limiter does not evict while all 10,000 keys are active | Documented (single process) |
| I-5 | Info | `npm audit`: one low, dev-only (minimatch via typescript-eslint); runtime audit clean; backend `pip-audit` clean; PR #43 open | Open |
| I-6 | Info | Source key rotation creates the new key before expiring the old one; a failure in between could leave an orphan active key | Not verified in practice. A fault-injection test would confirm |

Also confirmed sound by the review: RBAC on every route, JWT and refresh-token handling, API-key storage and
comparison, no operator-supplied query operators, no SSRF or command-execution surface, model-artifact
integrity checks, error and log hygiene, no unsafe HTML rendering in the frontend. In the real browser,
hostile strings placed in event descriptions, usernames, an incident title and an incident note rendered as
literal text with no injected elements, no `on*` attributes and no dialogs. Ingestion also rejected a hostile
`source_app` outright (strict pattern).

Not verified: runtime Mongo privileges inside a live container beyond the init script.

## 6. Docker resilience (disposable project)

`scripts/docker-resilience.sh` (refuses any project name not starting with `soclite-d18`; never removes
volumes): 29 of 29 passed.

- Clean start and health through the public entrypoint; login works.
- Backend restart: recovers, and an access token issued before it is still valid (stateless JWT).
- Backend stopped: the SPA is still served; the API fails closed. The first request after the stop gets a
  504 after nginx's 5 s connect timeout, later ones an immediate 502. Recovers when the backend returns.
- MongoDB restart: the backend recovered without being restarted, and data written before the restart
  survived (volume persisted).
- Missing `SOC_JWT_SECRET` or MongoDB password: Compose refuses to start.
- Read-only root filesystems (backend and frontend), writable tmpfs `/tmp`, non-root, all capabilities
  dropped, `no-new-privileges`, empty effective capability set.
- Network isolation: backend has no internet route, the frontend cannot reach MongoDB, neither MongoDB nor the
  backend publishes a port, and the frontend publishes on loopback only.

Limit: the frontend container does have a route out (it holds the published port). It serves static files
and proxies only to the backend.

## 7. Performance baseline

Through nginx to the backend to MongoDB, in the disposable stack, with about 40,000 synthetic events (two
benchmark runs; the first failed late in my script and left its data in place). Generated with
`scripts/perf-baseline.py`.

**The default ingest rate limit is a control, not a ceiling**: 600 events per minute per key. With it, a
500-event batch was accepted in 41 ms and the next batch returned 429. To measure raw capacity it was raised
in the disposable stack's override file only.

| Measure | Result |
|---|---|
| Ingestion, sequential, batches of 500 | about 14,600 events/s; batch p50 25 ms, p95 56 ms |
| Ingestion, 4 concurrent writers | about 19,800 events/s; batch p50 55 ms, p95 228 ms |
| Duplicate batch of 500 | 0 accepted, 500 duplicates, 41 ms |
| Detection run over the stored events (9 rules) | 5.6 s; 0 rule errors |
| Correlation run | 10 ms (nothing new to group in that run) |
| Event list and filter | p50 4.5 to 4.9 ms, p95 about 7 ms |
| Alert list and filter | p50 3.9 to 5.0 ms, p95 6.5 to 9.6 ms |
| Incident list and filter | p50 about 4 ms, p95 5 to 7 ms |
| Audit list and filter | p50 3.6 to 4.5 ms, p95 5.6 to 8.2 ms |
| Dashboard summary | p50 10.7 ms, p95 15.9 ms |
| Simulated response: request, approve, run | about 6 to 15 ms, 4 to 10 ms, 10 to 11 ms each |

Resources (coarse, sampled every 4 s): the backend peaked near 86% of one core and about 220 MiB; MongoDB
peaked near 33% CPU at about 235 MiB; nginx stayed under 3%. **Bottleneck: the single backend Python
process is CPU bound during ingestion and detection.** The batch-500 ingestion rate on this machine is far above the
default rate limit.

Limits of this measurement: one machine, synthetic data with a fixed mix, sequential reads, a short window,
coarse resource sampling. In one benchmark pass the second playbook ("Evidence summary and analyst notice")
returned 409 on an explicit approve because it needs no approval and starts approved; that is correct
behaviour.

## 8. Frontend validation (real backend, `playwright-cli`)

All main routes (dashboard, alerts, events, incidents and detail, response, rules, sources, audit, ML, administration) plus the not-found page, at 1280 px and 390 px width: every page rendered its heading, no
horizontal overflow, no error boundary, no console errors apart from the expected 401 from
`/auth/refresh` when no session cookie exists (the browser logs it). Deep links, including an incident
detail page, work on a fresh load. Keyboard tabbing follows the visual order and every focused element
shows a focus indicator. The one defect found (a CSP-blocked inlined font) is fixed. Not covered: screen-reader
testing, loading and empty states beyond what the routes showed, and a real mobile device.

## 9. Known limitations

- Detection thresholds are authored defaults; an attacker under a threshold is not caught (section 4).
- Scenario figures describe 15 authored scenarios only.
- Audit trail is not tamper-evident against a compromised database credential; audit writes are best effort.
- No TLS or HSTS; the stack assumes a local HTTP deployment.
- A single backend process; the in-memory rate limiter and correlation lock are per process.
- Collector lab results come from containers on a Docker Desktop VM, not bare hosts.
- No automated browser test suite; the browser checks were manual.
- Image tags are not pinned by digest; PR #43 is open; the collector stop-signal timing tests are intermittently flaky in CI.
- The disposable stack left its named volumes behind (`soclite-d18_*`); they were not deleted by policy.

## 10. Files

New: `backend/tests/integration/test_detection_scenarios.py`, `collector/tests/contract/test_e2e_pipeline.py`,
`frontend/src/build-config.test.ts`, `scripts/docker-resilience.sh`, `scripts/perf-baseline.py`, this report.
Changed: `docker-compose.yml` (networks), `frontend/nginx/default.conf` (headers),
`frontend/vite.config.ts` (fonts), `backend/app/modules/audit/service.py` (recursive sanitizer) and its tests,
`docs/architecture.md`, `docs/security.md`, `docs/roadmap.md`, `docs/README.md`.
