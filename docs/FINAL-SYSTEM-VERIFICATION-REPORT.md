# Final system verification report (Day 30)

Scope: final verification of SOC-Lite for an academic evaluation and a local demonstration. Everything here
was run on 2026-12-12 on a developer machine (macOS, Docker 29.9.3, Docker VM about 4 GB, 8 CPUs) from branch
`chore/day-30-final-release`, which starts at `5791afe` (the merged Day 29 work). **SOC-Lite is not claimed to
be production ready**: it ran over plain HTTP on loopback, there is no backup or rollback procedure, and no
production deployment or production-scale load was tested. See [KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md).

Evidence for each claim is listed in [day-30-evidence/README.md](day-30-evidence/README.md).
The APORIA repository was not modified (it stayed at `0aa5e62` with a clean working tree throughout).

## 1. Verdict

| Question | Answer |
|---|---|
| Does a fresh Compose deployment come up healthy from the documented steps? | Yes (3 of 3 services healthy; admin created with the documented CLI; see section 3) |
| Does the full workflow work: events in, detection, alerts, incidents, dashboard? | Yes, on real stacks (section 4) |
| Are the automated suites green? | Locally yes, with one intermittent APORIA scenario and one APORIA ordering issue, both disclosed (sections 2 and 6). On PR #53 the Collector CI job failed on the first run because of a test race that is fixed in a follow-up commit (section 6); the result of the re-run is recorded in the PR |
| Any regression against Day 29? | No |
| Ready for the Day 30 academic evaluation and local demonstration? | Yes, with the limitations stated |
| Ready for production? | **No, and not claimed** |

## 2. Test results

### 2.1 Real-stack integration tests (SOC-Lite and APORIA talking to a running Compose stack)

| Test | Stack | Result |
|---|---|---|
| APORIA `final-demo` (4 tests) | `soclite-d30`, port 18100 | 4 passed |
| APORIA attack simulation `test:attack` (18 scenarios) | `soclite-d30b`, fresh | 18 scenarios passed; the analyst-UI spec failed on the first run (it runs before the simulation has created data) and passed when re-run alone |
| APORIA incident lifecycle `test:incidents` (18) | `soclite-d30d`, fresh | 18 passed |
| APORIA incident lifecycle, earlier attempt | `soclite-d30c`, fresh | **Scenario W failed; the run ended 14 passed, 1 failed, 3 not run**. See section 6 |
| Linux and nginx collector demonstration (real systemd, sshd, nginx) | `soclite-d30` | 53 events delivered, 0 rejected, four alerts and one incident (section 4) |
| Browser authentication checks (6) | `soclite-d30` | 6 of 6 passed |

### 2.2 Mock-based or single-service tests (they do **not** prove behaviour on a real stack)

| Test | Why it is not a real-stack test | Result |
|---|---|---|
| APORIA `test:soc` | Events go to a mock receiver on port 18991, not to SOC-Lite | 6 passed |
| APORIA `test:journeys` | Storefront journeys; lab suites are skipped here | 57 passed, 63 skipped |
| APORIA `test:e2e` (desktop and mobile) | Storefront browser tests | 127 passed, 5 skipped (viewport-specific skips inside the specs) |
| APORIA lint and typecheck | Static checks | clean |
| Backend unit tests | No database | 1109 passed |
| Backend integration tests | Real MongoDB, but a throwaway instance and the app in process, not the Compose stack | 797 passed (9 chunks) |
| Collector contract tests | Backend code with a throwaway MongoDB | 57 passed |
| Collector unit and process tests | In process | 1229 passed (1228 plus one regression test added after the PR's first CI run) |
| Frontend Vitest | jsdom and mocks | 770 passed (50 files) |

Static checks: backend ruff, ruff format and mypy clean (259 files); collector ruff, format and mypy clean
(103 files); frontend Prettier, ESLint, `tsc` and the production build clean.

### 2.3 Coverage

| Area | Coverage |
|---|---|
| Backend (unit and integration combined) | 96% (10 678 statements, 329 missed) |
| Frontend | 92.95% statements, 84.47% branches, 90.15% functions, 93.92% lines |

Backend coverage was combined from ten pytest runs against throwaway MongoDB instances restarted between
chunks, because one MongoDB for the whole suite exhausts the 4 GB Docker VM (limitation 8). The collector
has no coverage measurement.

### 2.4 Regression against Day 29

| Suite | Day 29 | Day 30 |
|---|---|---|
| Backend unit | 1105 + 4 new | 1109 |
| Backend integration | 797 | 797 |
| Collector contract | 57 | 57 |
| Collector unit and process | 1228 (one intermittent failure in 2 of 6 full runs) | 1228 locally (passed); the PR's first CI run failed one collector test; 1229 after the fix, 8 of 8 local full runs passed |
| Frontend | 770 | 770 |
| APORIA journeys / e2e / soc | 57 / 127 / 6 | 57 / 127 / 6 |
| APORIA lifecycle | 18 of 18 (after one failure on a polluted stack) | 18 of 18 on one fresh stack, one failure on another |
| APORIA final demo | 4 of 4 | 4 of 4 |

No count decreased and no test was removed, skipped or weakened. The differences are the new coverage
figures and the scenario W failure on one fresh run.

## 3. Deployment verification (fresh isolated Compose stack)

Project `soclite-d30`, frontend published on `127.0.0.1:18100`. The user's own `soc-lite-*` stack stayed up.

| Step | Result |
|---|---|
| `docker compose config --quiet` with the generated environment | valid; the CORS default rendered as `http://localhost:18100,http://127.0.0.1:18100` |
| `docker compose up --build -d` | mongo, backend, frontend built and started with no errors |
| Health | all three services `healthy` |
| `create-admin` | created; the command prompts interactively, so the password was supplied on stdin from a mode-600 file |
| `/health`, `/api/v1/health` | `{"status":"ok","service":"SOC-Lite","version":"0.1.0"}` |
| Authenticated API | login 200; events, alerts, incidents, sources, dashboard 200; 22 rules listed |
| Unauthenticated API | 401; a foreign origin on `/auth/refresh` gets 403 |

## 4. Workflow demonstration

### 4.1 APORIA to SOC-Lite

The APORIA `final-demo` spec ran unmodified against the stack: wrong key refused (401), right key accepted, a
real storefront event stored without personal data, a mixed attack by one account (refused admin access,
other customers' records, checkout failures) grouped into **INC-0001** with the bystander excluded, the analyst
UI through the whole lifecycle, and the dashboard agreeing with the API. One deviation: the spec hardcodes the
assignee label `labadmin (admin)`, so a second administrator named `labadmin` was created with
`create-admin --force` instead of editing APORIA.

### 4.2 Linux SSH and nginx collection

A throwaway Ubuntu 24.04 container ran real systemd (PID 1), rsyslog, openssh-server and nginx, with the
collector installed from the wheel under the unit from `collector/README.md`. Traffic was generated by the
container to its own address, 172.24.0.3: 12 failed SSH password logins and one successful login (real sshd,
not `logger`), 23 distinct 404 paths and 12 traversal, sensitive-file and scanner-agent requests (nginx).
Result: 50 events sent, 0 rejected, 0 duplicates; detection ran by itself on its 60-second interval:

| Alert | Rule | Severity |
|---|---|---|
| 12 failed authentications from 172.24.0.3 | `auth.repeated_failed_login` | medium |
| Successful login from 172.24.0.3 after 12 failures | `auth.success_after_failures` | high |
| 15 suspicious web requests | `web.suspicious_requests` | medium |
| 35 not-found responses across 35 paths | `web.not_found_scan` | low |

The four alerts were grouped automatically into **INC-0002** (high; shared IP 172.24.0.3 and account `demo`).
`sudo -l` produced no stored event, so no claim is made about sudo events in this demonstration.

### 4.3 Incident lifecycle

INC-0002 was assigned, set to investigating, given a note, then contained, resolved (with a resolution) and
closed, through the API; the timeline in the UI shows each step. The first attempt used wrong status names and
payloads and returned 422; the correct values come from `docs/api-reference.md` (`contained`, a `resolution`
object for `resolved`, a `note` for `closed`). The full lifecycle with reopen is also exercised by the APORIA
lifecycle suite (18 of 18).

### 4.4 Dashboard against the API

| Value | Dashboard | API |
|---|---|---|
| Events (last 24 h) | 69 | 69 |
| Open alerts | 7 | 7 |
| Open incidents | 1 | 1 |
| Alerts by severity (critical, high, medium, low) | 0, 1, 4, 2 | 0, 1, 4, 2 |
| Top source IP | 172.24.0.3, 50 events | 172.24.0.3, 50 events |
| Mean time to resolve | 1 min (1 resolved) | 1.1 minutes, sample size 1 |

By the end of testing the stack held 72 events (53 from the collector host).

### 4.5 Browser authentication

On `http://127.0.0.1:18100`: an unauthenticated `/dashboard` redirects to `/login`; login lands on the
dashboard; a reload keeps the session; a deep link to `/incidents` keeps the session; logout returns to
`/login`; a protected route after logout redirects to `/login`. These passed twice (Phases 3 and 4).

### 4.6 Persistence and recovery

After restarting MongoDB and the backend the data was identical (events, alerts, incidents, INC-0002 still
closed), the stack returned to healthy, and the collector kept running and delivered new events afterwards.

## 5. Docker and security findings

| Check | Result |
|---|---|
| Published ports | Only the frontend, on `127.0.0.1`. Backend and MongoDB publish nothing; host ports 27017 and 8000 are closed |
| Networks | `data` and `app` are internal; `public` is not. The frontend cannot reach MongoDB; the backend can |
| MongoDB authentication | An unauthenticated read is refused (`Unauthorized`) |
| Backend and frontend | Read-only root filesystem, non-root (10001 and 101), all capabilities dropped, `no-new-privileges`; writes to `/app`, `/etc` and the web root fail |
| **MongoDB** | **The root filesystem is writable.** It starts as root, drops to `mongodb`, and keeps five capabilities (`CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE`, `FOWNER`); it also has `no-new-privileges`. Earlier documents implied all three containers were read-only; they were corrected on Day 30 |
| Headers | CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`; **no HSTS** (HTTP only) |
| Resource limits | None set in Compose |
| Unauthenticated and error responses | 401 for protected routes; problem+json without stack traces |
| Secret scan (gitleaks v8.30.1) | No findings in `docs/`; history shows only two synthetic test fixtures in the first collector commit, unchanged from Day 29. No generated secret appears in any committed file |
| npm audit | 0 production findings; 1 low-severity transitive development finding (`minimatch`) |
| **pip-audit** | **Not re-run on Day 30.** The tool could not be fetched (the sandbox blocked running it as a one-off package) and the attempt was not worked around. The lockfiles and manifests are byte-identical to the Day 29 baseline, where it was clean, but a newer vulnerability database could report differently |

## 6. Failures and intermittent results (nothing hidden)

- **APORIA incident lifecycle, scenario W, is intermittent.** Across Day 29 and Day 30 it passed on two fresh
  stacks and failed on one fresh stack (`soclite-d30c`), and failed on one stack polluted with attack data. The
  one failure whose detail was captured (Day 29, polluted stack) was the check "UI: the analyst's note and
  assignee are visible". From the frontend source, the incident page heading renders from the incident query
  while the timeline (notes, assignee) loads from a separate query, and the spec reads the page text as soon as
  the heading appears. This is the likely cause. It is not proven for the `soclite-d30c` failure, whose detail
  was not saved. The product behaviour is correct (the timeline shows the note). The race is in APORIA's spec,
  which was not modified.
- **APORIA `test:attack` ordering.** On a fresh stack the analyst-UI spec runs before the simulation has
  produced data and fails; run alone afterwards it passes. This was seen on Day 29 and Day 30.
- **Collector CI failure, root cause found and fixed in this PR (limitation 16).** The Collector job failed on
  the PR's first CI run (`test_a_second_signal_during_a_request_exits_143_without_committing`: 1 failed, 1227
  passed). The same job had already failed on `main` at `9825730` and at `5791afe`, the Day 29 merge, which
  was not checked after that merge. The cause is a race in the tests: they appended log lines when the collector
  reported "running", which is published before the tailer's first poll attaches to the log, so lines appended
  in between were never read (0 events delivered). A 0.6 s first-poll delay in a scratch copy of the collector
  reproduced the failures (8 of 9 process tests and the unit stop-signal tests failed; 0 of 12 lines delivered
  in a probe) and the fixed tests pass under the same delay. CPU load alone did not reproduce it, so the
  exact trigger on CI runners is inferred, not observed. The fix changes only collector test files, with a
  regression test that fails if the old trigger is used. One timer-based test
  (`test_run_stops_on_request_even_while_backing_off`, a 0.2 s stop timer) is still sensitive to a slow first
  poll under the artificial delay and was left unchanged.
- **My own errors, corrected:** a first `test:soc` attempt on Day 29 used the wrong server; on Day 30 a stale
  exported `FRONTEND_PORT` put one stack on 18101 instead of 18102, and a provisioning script aborted early. No
  data or test results were affected; the affected run was repeated.

## 7. MongoDB memory

Unchanged from Day 29: the running stack is small (about 135 MB for MongoDB), while the integration test suite
makes MongoDB's memory grow by about 6 MB per test because of per-test databases, so all integration tests
cannot share one MongoDB on a 4 GB Docker VM. The suites were run in chunks of six files with a restart between.

## 8. Teardown

Only the four Day 30 stacks (`soclite-d30`, `-d30b`, `-d30c`, `-d30d`) and the `d30-collector-demo` container
were removed, after confirming exact ownership by Compose project label. The `soc-lite-*` containers and
`soc-lite_*` volumes were not touched. Generated secret files remain in mode-600 files under `/tmp`
(`/tmp/d30`, `/tmp/d30lab`, `/tmp/lab-soclite-d30b|c|d`) and were deliberately not deleted.

## 9. What this report does not show

Production deployment, TLS, high availability, backup and restore, upgrade and rollback, large event volumes,
Rocky Linux or SELinux, journald-only hosts, real internet-origin attacks, email delivery, and a real SMTP
configuration. The demonstration used synthetic traffic generated on the machine under test.
