# Day 29 final testing and release preparation report

Scope: final regression, deployment checks and known limitations for the SOC-Lite release. This was a
stabilisation day: no features were added and no detection threshold, test assertion or security control was
changed. Nothing was pushed, merged, deployed or opened as a pull request.

## 1. Baseline

| Repository | Commit at start | Branch |
|---|---|---|
| SOC-Lite | `0ef7954` (main, Day 28 merged, CI green) | `chore/day-29-final-testing` |
| APORIA | `0aa5e62` (main, Day 28 merged) | `main`, no changes needed |

Baseline facts re-checked: 67 API operations (equal to the API reference), 62 settings (all in
`configuration.md`), 22 rules (16 on by default, 6 off, every key in `detection-rules.md`, default values
present), Compose configuration renders, no memory limits are set.

## 2. Regression results

Run against throwaway MongoDB containers (`mongo:8`, `--memory=1200m --wiredTigerCacheSizeGB 0.4`), restarted
between integration chunks. The user's own containers and dev servers were not touched.

| Suite | Command (from the named directory) | Result |
|---|---|---|
| Backend unit | `backend`: `pytest tests/unit` | 1105 passed; the 4 tests of the new file were added after that run started and pass separately (`4 passed`), so 1109 in total |
| Backend integration | `backend`: nine chunks of six files, `TEST_MONGODB_URI` set | 61 + 120 + 125 + 134 + 90 + 104 + 93 + 59 + 11 = **797 passed**, 0 failed |
| Backend ruff, format, mypy | `ruff check`, `ruff format --check`, `mypy` | clean (260 files formatted, 259 files typed) |
| Collector contract | `collector`: `SOC_CONTRACT_REQUIRED=1 PYTHONPATH=src:../backend pytest tests/contract` | 57 passed |
| Collector unit and process | `collector`: `pytest tests/unit tests/process` | 1228 passed in 4 of 6 full runs; **1 test failed in the other 2** (see below) |
| Collector ruff, format, mypy | | clean (103 files typed) |
| Frontend | `typecheck`, `lint`, `format:check`, `test`, `build` | all exit 0; **770 tests passed** |
| Docker images | `docker build backend`, `docker build frontend` (own tags) | both build |
| Compose | `docker compose config --quiet` | valid |
| nginx | `nginx -t` in the frontend image | syntax ok |
| Secret scan | gitleaks v8.30.1, working tree and history | see section 8 |
| APORIA lint, typecheck | `npm run lint`, `npm run typecheck` | clean |
| APORIA `test:journeys` | Playwright's own server | 57 passed, 63 skipped (environment-gated lab suites, run below) |
| APORIA `test:e2e` | desktop and mobile | 127 passed, 5 skipped (viewport-specific skips inside the specs) |
| APORIA `test:soc` | Playwright's own server | 6 of 6 passed |
| APORIA attack simulation | fresh lab stack | 18 scenarios passed; the analyst-UI spec passed when re-run (see below) |
| APORIA incident lifecycle | fresh lab stack | 18 of 18 passed |
| APORIA final demo | fresh lab stack | 4 of 4 passed |
| APORIA `test:db` | not run | it needs APORIA's database, which was not part of this isolated run |

Failures and how they were handled:

- **Collector unit test, intermittent.** `test_a_stop_signal_shuts_down_cleanly_and_restores_the_process`
  (variants 15 and 1) failed in 2 of 6 full runs, both of which took about 49 s; the 4 passing full runs took about
  19-20 s, and it passed in 5 of 5 isolated runs. The assertion was not changed. The failure
  detail was not captured, so the timing cause is suspected, not proven. Known limitation 16 (root cause found and fixed on Day 30: a start-up race in the tests).
- **`test:soc` first run failed** because my hand-started lab server already occupied port 3100 and the spec
  needs Playwright's own server. After stopping it, 6 of 6 passed. A set-up error, not a regression.
- **`test:attack`**: the analyst-UI spec ran before the simulation had produced data and failed once; it
  passed when run alone. **Incident lifecycle** scenario W failed one UI check on a stack that already held
  attack-simulation data; on a fresh stack all 18 passed. Both are run-order and fresh-stack requirements
  (limitation 18), not product regressions.
- The APORIA suites overwrite committed evidence images; they were restored with `git checkout -- docs`, and
  APORIA's working tree is clean.

## 3. Docker and Compose validation

- Images build; `docker compose config` renders; `nginx -t` passes.
- Required variables are enforced: with an empty environment Compose fails naming `SOC_JWT_SECRET` and
  `MONGO_APP_PASSWORD`.
- Network isolation: `data` (MongoDB, backend) and `app` (backend, frontend) are internal; only the frontend
  is published, on `127.0.0.1`. The backend and MongoDB publish no ports.
- MongoDB runs with authentication and a `readWrite` application user.
- Hardening verified in the compose file and running: read-only root filesystems for the backend and frontend
  (not MongoDB, whose root filesystem is writable; corrected on Day 30), `cap_drop: ALL` (MongoDB adds back five
  capabilities), `no-new-privileges`, non-root users (backend 10001, frontend 101; MongoDB drops to `mongodb`).
- Health checks report `healthy`; `restart: unless-stopped` restarted the backend after an in-container
  SIGTERM (`docker kill` is a manual stop for Docker and does not restart; not a defect).
- Security headers on the nginx responses: CSP, `X-Content-Type-Options`, `X-Frame-Options: DENY`,
  `Referrer-Policy`, `Permissions-Policy`; `Cache-Control: no-store` on API responses. No HSTS (HTTP only).
- No memory or CPU limits are set (limitation 15).

## 4. Configuration fixes

| Issue | Finding | Fix | Evidence |
|---|---|---|---|
| Allowed web origin | The Compose default `SOC_CORS_ALLOWED_ORIGINS` was the Vite origin (`http://localhost:5173`). The refresh and logout endpoints reject an `Origin` not on the list, so in a browser on port 8080 a page reload returned 403 from `/auth/refresh` and signed the user out. Confirmed in the code and at runtime. | The Compose default derives from `FRONTEND_PORT` (`localhost` and `127.0.0.1`); `.env.example` no longer pins the value | Browser run: login, session kept on reload, deep link, protected route, logout; `evil.example` origin rejected (400/403). Commit `2d665e8` |
| `SOC_LOG_JSON` | `.env.example` said `false`; code and Compose default `true` | Example now `true` with a comment | Same commit |
| Automatic correlation | Code default off, Compose and example on, detection every 60 s in Compose/example, 0 in code | No change (by design); documented and pinned by tests | `backend/tests/unit/test_deployment_defaults.py` (4 tests); runtime run grouped incidents automatically |
| API example | `GET /alerts/{id}` example lacked required fields | Completed | Commit `7a8c636`; all 15 response examples validate against OpenAPI |

Earlier documents (setup, security, configuration, documentation audit) had described "reload signs you out"
as a limitation; they now describe the fix (commit `f61f173`).

## 5. MongoDB investigation

Question: why did running the whole backend integration suite exhaust memory on the 4 GB Docker VM?

Method: the heaviest chunk (134 tests) ran against a `mongo:8` container, once uncapped and twice capped
(`--memory=1200m --wiredTigerCacheSizeGB 0.4`), sampling `docker stats` and `serverStatus` every 4 seconds,
with a 150 s idle observation after one run. No destructive operation outside the throwaway containers.

| Measurement | Result |
|---|---|
| Resident memory during the chunk | about 110 MB rising to 850-950 MB (about 6 MB per test) in all three runs |
| WiredTiger cache | 20-30 MB throughout: **not** the cause; capping it does not help |
| Active data handles | 21 rising to about 13 700, i.e. about 100 per test (collections and indexes of a per-test database) |
| OOM kills | none for one 134-test chunk |
| After the run | handles released to 22 in about 2 minutes; resident memory about 700 MB after 2.5 minutes |
| Compose stack at rest | MongoDB about 135 MB, backend 20-50 MB, nginx under 10 MB |

Root cause (confirmed by measurement): each integration test creates a database with all collections and
indexes; MongoDB's per-collection and per-index handle and metadata memory is outside the WiredTiger cache
and the allocator returns it slowly. About 800 tests against one MongoDB need about 5 GB, which exceeds the
4 GB VM. The same reason explains why the earlier single-instance run was OOM-killed.

Not a defect in the application: the product uses one database. No code change was made: the proper fix
(one database per session with collection clearing) alters test isolation and was judged too risky to do
during stabilisation. Recommended resources: run chunks of about six files with a Mongo restart between
them, or at least 6 GB Docker VM memory. Compose resource limits are not recommended until the deployment's
own volume is measured. Connection counts stayed between 5 and 13; no query-pattern problem was observed.

## 6. Collector validation

A real systemd was used: an Ubuntu 24.04 container running `/sbin/init` as PID 1 with rsyslog and sudo
(`collector/lab/systemd/Dockerfile`, `validate.sh`, commit `07c79df`). Host systemd was not touched. The
script installs the wheel into a venv, creates an unprivileged user in group `adm`, installs the documented
unit and checks, with **24 of 24 passed**: systemd is PID 1 and the system is running; the service starts, is
enabled and runs as the unprivileged user; real sudo/PAM events and synthetic sshd lines (documentation
address range) are parsed and arrive in SOC-Lite; the service restarts after `SIGKILL` (new PID,
`NRestarts=1`); after exit status 5 (permanent delivery halt) systemd does not restart it; `systemctl stop`
finishes within 15 s and the journal shows a clean stop; the hardening options are in effect.

Not validated: a booted VM, Rocky Linux and SELinux, journald-only hosts, real sshd traffic. The collector
README and `docs/collectors.md` now contain the install procedure and this status (commit `f61f173`).
The unit parsing alone is not evidence; the container run is.

## 7. Documentation verification

| Check | Result |
|---|---|
| 67 operations vs the API reference | match (no missing and no extra operation) |
| JSON examples vs OpenAPI | 15 of 15 response examples validate; the previously unvalidated pair was resolved (one example completed) |
| 62 settings | all documented in `configuration.md` |
| Compose and collector variables | checked; Compose values corrected for CORS and `SOC_LOG_JSON` |
| 22 rules | keys, default state and threshold values match `detection-rules.md` |
| Collector example event | the complete example log line parses with the real `LineParser`; the sudo example is elided in the document by design |
| Links | every relative link resolves; one anchor (`#audit_logs-append-only`) was flagged by my checker but is valid on GitHub (underscore kept) |
| Mermaid | **syntax-checked, not visually verified** (no renderer could be installed; the npm registry install was refused) |
| Setup guide | followed through the Compose path on an isolated stack; not on a clean machine |
| nginx routing | `/api/v1/ready` returns 404 and `/docs`, `/openapi.json` return the SPA page through nginx; now documented |

## 8. Security results

- Dependencies: `pip-audit` clean; `npm audit` 0 production findings and 1 low transitive development finding
  (`minimatch`).
- Unauthenticated calls to events, alerts, incidents, users, audit, rules and dashboard return 401; ingest
  with a missing or wrong key returns 401; unknown routes and malformed JSON return problem+json (404/422)
  with no stack trace; health endpoints return only status, service and version.
- CORS and the CSRF guard: an unlisted origin is rejected on refresh and logout; the `soc_refresh` cookie is
  `HttpOnly`, `SameSite=Strict`, path-scoped; `Secure` applies in production mode only.
- Containers and network: see section 3; MongoDB and the backend are not reachable from the host.
- Secret scan: gitleaks v8.30.1 on the working tree reports only ignored local files (a local environment file
  that was not read, and a pytest cache); on history it reports two findings in the first collector commit,
  both synthetic test data (`abcdef123456` in a redaction test and a test-data constant). The CI secret
  scan on main (`0ef7954`) passed with full history; the difference between the local and CI result is not
  explained. No secret was printed and no environment file was read or changed.
- Not tested: TLS, HSTS, production mode, penetration testing. No claim of production readiness is made.

## 9. End-to-end results

Fresh isolated stack (own project and port, backend built from the working tree): start, health, sign-in,
ingestion with a wrong and a right key, detection, alerts, automatic correlation into one incident, the
analyst investigation and the full lifecycle (open, assign, investigate, note, contain, resolve, close,
reopen), dashboard and filters agree with the API (APORIA final demo 4 of 4; lifecycle 18 of 18; attack
simulation 18 scenarios). Persistence: after two restarts of MongoDB and the backend the stored data was
identical (19 events, 3 alerts, 1 incident) and the stack returned to healthy. A browser session survived a
reload and ended at logout. APORIA integration: the storefront, authentication, authorization, commerce and
administration events (`test:soc`, 6 of 6) and the SOC-Lite side were exercised against the isolated stack.

## 10. Known limitations

See [KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md): 18 entries. None blocks a local demonstration. Production use
is blocked by volume testing (11), the lack of a verified deployment (12) and plain HTTP without backups or
automated rollback (17).

## 11. Release readiness assessment

**Ready for the Day 30 local demonstration and evaluation release, with the limitations above stated.**
**Not ready for, and not claimed for, production use.**

Basis: all backend, collector contract, frontend and APORIA suites pass; the two configuration defects found
(CORS origin, `SOC_LOG_JSON`) are fixed and tested; the collector service was validated under real systemd in
a container; data survives restarts; the one intermittent collector test is understood to be load-related
but unproven, and does not affect the product behaviour seen in the systemd run.

Commits on `chore/day-29-final-testing` (local only):

| Commit | Content |
|---|---|
| `2d665e8` | Compose CORS default, `.env.example`, deployment-defaults regression test |
| `7a8c636` | API reference example completed |
| `07c79df` | systemd lab (Dockerfile, `validate.sh`) |
| `f61f173` | Documentation updates for CORS, collector install and systemd status, nginx routing |
| (final commit) | KNOWN-LIMITATIONS, RELEASE-CHECKLIST, this report, docs index |

## 12. Day 30 recommendations

1. Review and push the Day 29 branch, run CI (including the full-history secret scan).
2. Decide whether to keep the collector timing test as is or capture its failure detail on the next failure
   and fix the wait.
3. Run the demonstration from `docs/FINAL-DEMO-SCRIPT.md` in the APORIA repository on a fresh
   stack, starting with `docker compose up` from the release commit (not from a stack that has been used for
   other suites).
4. State the limitations in the demonstration: shared-IP incidents, per-IP thresholds, on-demand detection
   outside Compose, no TLS.
5. After the release, schedule: Mongo test-database reuse, a journald collector reader, TLS and backup
   documentation, a load test, and diagram rendering in CI.
