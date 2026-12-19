# Known limitations (Day 29, updated on Day 30)

This list is what a reviewer or operator should know before relying on SOC-Lite. Each entry says what it
is, what it affects, whether it is **confirmed** (reproduced or read directly in the code) or **suspected**
(plausible but not reproduced), whether it **blocks** a local demonstration or evaluation release, and what
would improve it. Nothing here is a claim of production readiness: SOC-Lite has not been deployed to or
validated in a production environment.

Release-blocking means "blocks the Day 30 local demonstration/evaluation release". Several entries would
block a production deployment; that is stated where it applies.

| # | Limitation | Status | Blocks demo release? |
|---|---|---|---|
| 1 | Incident correlation merges accounts that share an IP | confirmed | no |
| 2 | Per-IP authentication thresholds | confirmed | no |
| 3 | Cross-account distributed attacks are not correlated | confirmed | no |
| 4 | Correlation needs an account handle | confirmed | no |
| 5 | Anonymous requests blocked by the proxy are invisible | confirmed | no |
| 6 | Incidents carry no recommendations of their own | confirmed | no |
| 7 | Detection is on demand in the code and every non-Compose run | confirmed | no |
| 8 | MongoDB memory growth during the test suite | confirmed | no |
| 9 | Collector platform coverage | confirmed | no |
| 10 | GeoIP accuracy | confirmed | no |
| 11 | Production-scale volume is untested | confirmed | no (blocks production) |
| 12 | No verified production deployment | confirmed | no (blocks production) |
| 13 | Email delivery needs configuration | confirmed | no |
| 14 | Setup guide and diagram claims verified only in part | confirmed | no |
| 15 | No resource limits in Compose; nginx exposes only `/health` and `/api/v1/*` | confirmed | no |
| 16 | Collector signal tests raced with the collector's start-up (root cause found and fixed on Day 30) | confirmed; fixed in PR #53; one latent timer-based test remains | no |
| 17 | Plain HTTP only; no TLS, backups or rollback automation | confirmed | no (blocks production) |
| 18 | APORIA journey suites depend on a fresh stack and on run order; lifecycle scenario W is intermittent | confirmed (cause of W likely, not proven) | no |
| 19 | MongoDB's root filesystem is writable and the container starts as root | confirmed | no |
| 20 | Python dependency audit was not re-run on Day 30 | confirmed | no |
| 21 | The demonstration uses synthetic, self-generated traffic in a container | confirmed | no |

## 1. Incident correlation merges accounts that share an IP

- **What.** Incidents group alerts by shared source IP and shared account handle
  ([ADR-0018](adr/0018-incident-auto-grouping.md)). Two unrelated users behind one NAT or office address can
  appear in one incident (attack scenario V2).
- **Impact.** An analyst may see a bystander inside an incident. Grouping is advisory and the UI says so.
- **Status.** Confirmed (attack scenario V2 in the APORIA simulation; correlation code).
- **Improvement.** Weight account evidence above address evidence, or let an analyst split an incident.

## 2. Per-IP authentication thresholds

- **What.** The authentication rules count failures per source IP (and some per account). An attacker who
  spreads attempts over many addresses stays under each threshold (scenario L1).
- **Impact.** Slow or distributed guessing is missed unless the optional long-horizon rules are enabled
  (`auth.slow_brute_force`, `auth.password_spray`, `auth.distributed_brute_force` are off by default).
- **Status.** Confirmed. Thresholds were deliberately not changed on Day 29.
- **Improvement.** Per-account thresholds across addresses; enable and tune the long-horizon rules.

## 3. Cross-account distributed attacks are not correlated

- **What.** There is no rule or correlation step that joins several accounts attacked from several addresses
  into one incident.
- **Impact.** Such a campaign shows as separate alerts.
- **Status.** Confirmed (design limit recorded in ADR-0018 and the Day 25 report).
- **Improvement.** A campaign-level correlation stage; out of scope for the release.

## 4. Correlation needs an account handle

- **What.** Alerts join an incident only through a shared IP plus an account handle. Events without a
  handle (for example anonymous web requests, or a source that omits it) cannot be tied to an account.
- **Impact.** Account-less activity is alerted but not grouped by account.
- **Status.** Confirmed.
- **Improvement.** Optional identifiers such as session or device pseudonyms in the ingest contract.

## 5. Anonymous requests blocked by the proxy are invisible

- **What.** Requests that a reverse proxy or the host rejects before the application sees them (scenario
  V3: anonymous scanning of the admin console) produce no application event. Only the collector reading the
  proxy's access log can see them.
- **Impact.** Application-side detection alone misses them.
- **Status.** Confirmed.
- **Improvement.** Run the nginx collector on the proxy and use the web rules.

## 6. Incidents carry no recommendations of their own

- **What.** Advice lives in each alert's description. The incident detail has no recommended-steps text.
- **Impact.** Analysts read the alerts, not the incident, for next steps.
- **Status.** Confirmed (the Day 26 lifecycle suite records this as a partial).
- **Improvement.** Aggregate alert recommendations into the incident view.

## 7. Detection is on demand in the code and every non-Compose run

- **What.** The code defaults are `SOC_DETECTION_INTERVAL_SECONDS=0` and
  `SOC_INCIDENT_CORRELATION_ENABLED=false`. `docker-compose.yml` and `.env.example` set 60 seconds and
  `true`. Running the backend natively without those variables never raises alerts until
  `python -m app.cli detect` is run.
- **Impact.** An operator who starts the API outside Compose and sees no alerts may think detection is
  broken. The defaults are now pinned by `backend/tests/unit/test_deployment_defaults.py`.
- **Status.** Confirmed (code, Compose and runtime checked on Day 29).
- **Improvement.** None needed for the demo; consider logging a start-up notice when the interval is 0.

## 8. MongoDB memory behaviour

- **What.** The running stack is small: on the Day 29 lab MongoDB used about 130-140 MB at rest, the backend
  about 20-50 MB, nginx under 10 MB. The only memory problem reproduced is in the **test suite**. The
  integration tests create a database per test (`soclite_test_<hex>`) with all collections and indexes, and
  drop it afterwards. Measured on a capped and an uncapped `mongo:8` container running one 134-test chunk:
  MongoDB's resident memory grew from about 110 MB to about 900-950 MB (roughly 6 MB per test), active data
  handles from 21 to about 13 700, while the WiredTiger cache stayed at 20-30 MB. After the run the handles
  were released within about 2 minutes (to 22), but resident memory fell only slowly (about 700 MB after 2.5
  minutes). Capping `--wiredTigerCacheSizeGB` therefore does not bound this memory.
  Running all roughly 800 integration tests against one MongoDB therefore needs about 5 GB, more than the
  4 GB Docker VM of the development machine, which is why one MongoDB for the whole suite was OOM-killed
  earlier.
- **Impact.** Developers running the full integration suite on a small Docker VM. No effect on the Compose
  stack: it uses one database and was stable across restarts.
- **Status.** Confirmed for the test suite (measured); the Compose stack under production load is not
  measured.
- **Mitigation (no code change made).** Run the integration tests in chunks of about six files and restart
  the throwaway MongoDB between chunks (the recipe in `docs/development.md`), or give the Docker VM at least
  6 GB. For the Compose stack set a container memory limit only after measuring your own volume.
- **Improvement.** Reuse one database per test session and clear collections between tests (a test
  infrastructure change that was judged too risky to make during stabilisation).
- **Blocks release?** No.

## 9. Collector platform coverage

- **What.** The collector reads text log files (sshd, sudo, su, PAM; nginx access and error). The systemd unit
  was validated on Day 29 in an Ubuntu 24.04 container running systemd as PID 1, not on a booted VM. Not
  validated: Rocky Linux with SELinux enforcing, hosts that log only to the journal (no `/var/log/auth.log`),
  real sshd traffic (synthetic sshd lines written with `logger` were used), Windows and macOS (not
  supported).
- **Impact.** Operators on other platforms must verify the unit and log access themselves.
- **Status.** Confirmed.
- **Improvement.** A VM-based test matrix; a journald reader.

## 10. GeoIP accuracy

- **What.** The geographic rules (`auth.new_country_login`, `auth.impossible_travel`, off by default) use an
  operator-supplied offline database. Accuracy is that of the database and is coarse for mobile networks, VPNs and
  carrier NAT.
- **Impact.** False positives and negatives for the two geo rules.
- **Status.** Confirmed (documented in `docs/geoip-and-suspicious-login.md`).
- **Improvement.** Keep them disabled unless a current database is installed; tune the accuracy radius.

## 11. Production-scale volume is untested

- **What.** The benchmarks and labs use thousands of events, not millions. Rate limiters and the event bus
  are in-process and single-worker.
- **Impact.** Capacity, retention cost and index behaviour at scale are unknown.
- **Status.** Confirmed (no large-volume run exists).
- **Improvement.** A load test and a retention plan before any production use.

## 12. No verified production deployment

- **What.** Everything was verified on a developer machine with Docker Compose bound to `127.0.0.1`.
- **Impact.** No claim is made for HTTPS, a public network, a managed MongoDB, hosting or availability.
- **Status.** Confirmed.
- **Improvement.** A staged deployment with its own validation; see [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md).

## 13. Email delivery needs configuration

- **What.** Alert and incident notification e-mail needs an SMTP configuration. Without it the notification
  path is inactive (APORIA's lab uses an outbox instead of sending).
- **Impact.** No notification e-mail until configured; the Day 29 runs did not send real e-mail.
- **Status.** Confirmed (not exercised with a real mail server).
- **Improvement.** Document and test one reference SMTP setup.

## 14. Setup guide and diagram claims verified only in part

- **What.** The Day 29 verification confirmed the endpoint count (67 operations, matching the API reference),
  the 62 settings, the 22 rules with their default state and thresholds, the JSON examples against the
  OpenAPI schema, the Compose variables, and local links. Mermaid diagrams were checked for structure
  only: **syntax-checked, not visually verified** (no renderer could be installed). The setup guide was
  followed through its Compose path in an isolated stack, not on a clean machine.
  `docs/adr/0014-linux-collector.md` still states that the systemd unit is untested; it is a historical
  record and `docs/collectors.md` carries the current status.
- **Impact.** A diagram or a platform-specific step may be wrong.
- **Status.** Confirmed.
- **Improvement.** Render the diagrams in CI; follow the guide on a clean VM.

## 15. No resource limits in Compose; limited routes through nginx

- **What.** `docker-compose.yml` sets no memory or CPU limits. Through nginx only `/health` and `/api/v1/*`
  reach the backend: `/api/v1/ready` returns 404 and `/docs` and `/openapi.json` return the single-page app,
  not Swagger.
- **Impact.** One container can use all of the Docker VM's memory; readiness and OpenAPI are reachable only on
  the backend itself.
- **Status.** Confirmed.
- **Improvement.** Add limits after measurement; proxy `/ready` internally if an external probe needs it.

## 16. Collector signal tests raced with the collector's start-up (root cause found and fixed on Day 30)

- **What.** Several collector tests (the signal and shutdown tests in `tests/unit/test_cli_run.py` and
  `tests/process/test_run_process.py`) appended log lines as soon as the collector reported
  `lifecycle = running` or wrote `delivery_status.json`. Both are published **before** the tailer's first poll
  attaches to the log. With no checkpoint and `from_start = false`, a source starts at the end of the file as it
  is when the tailer attaches, so lines appended in between are treated as old and never sent: the tests saw
  0 events delivered. The same family failed intermittently for a long time: the Day 18 report already notes
  intermittent stop-signal failures in CI; locally 2 of 6 full runs failed on Day 29 (one test); CI failed on
  `main` at `9825730` and at `5791afe` (the Day 29 merge, so `main` was red after that merge, which was not
  checked at the time) and on PR #53's first run (a different test, `test_a_second_signal_during_a_request…`),
  each time 1 failed and 1227 passed in 41 to 54 s.
- **Evidence for the cause.** In a patched scratch copy of the collector with the first poll delayed by 0.6 s, a
  probe delivered 12 of 12 lines with no delay and 0 of 12 with it; 8 of 9 process tests and the unit
  stop-signal tests then failed, each after waiting out its timeout, including the test that failed on CI. With
  the fixed tests the same delay passes. CPU load alone did not reproduce it (0 failures in 40 runs of the failing
  test and 3 full runs under 16 busy loops), so *how* a CI runner opens the window is inferred from the mechanism
  and the delay experiment, not observed directly.
- **Fix (tests only; collector behaviour is unchanged).** A shared helper `source_attached` (the write-ahead
  checkpoint written at attach time, safe to read while the collector runs) is now what the process tests'
  `wait_running` and the unit tests wait for before appending, and `test_runner` waits for the first poll to
  report the missing source. A regression test,
  `test_lines_appended_once_attached_are_sent_even_if_the_first_poll_is_slow`, delays the first poll on
  purpose; it fails if the old trigger is used. No assertion was weakened or removed.
- **Product note.** On the very first start of a source with no checkpoint, lines written between the service
  reporting "running" and its first poll are not collected. This is the documented "start at the end of the
  file" behaviour (`from_start = true` reads existing content); it is a window of milliseconds in normal use.
- **Remaining.** `tests/unit/test_pipeline_delivery.py::test_run_stops_on_request_even_while_backing_off` stops
  the run after a 0.2 s timer and fails if the first poll takes longer than that. It failed only under the
  artificial 0.6 s delay, never in CI, and was not changed.
- **Impact.** Red CI on collector pull requests and on `main` until the fix; no product defect was found.
- **Status.** Fixed in PR #53 (collector test files only). Whether CI is stable afterwards is recorded in the PR.

## 17. Plain HTTP only; no TLS, backups or rollback automation

- **What.** The Compose stack serves HTTP on loopback. Production mode requires HTTPS origins and `Secure`
  cookies but nothing in the repository provisions certificates. There is no backup script and no automated
  rollback.
- **Impact.** Any real deployment must add TLS termination, backups and an upgrade/rollback procedure.
- **Status.** Confirmed.

## 18. APORIA journey suites depend on a fresh stack and on run order; lifecycle scenario W is intermittent

- **What.** `pnpm test:incidents` and the final demo assume a fresh SOC-Lite stack, and the suites overwrite
  committed APORIA evidence images (restore them with `git checkout -- docs` in the APORIA repository).
  `pnpm test:attack` on a fresh stack runs its analyst-UI spec before the simulation has created data and
  fails once (seen on Day 29 and Day 30); run alone afterwards it passes. `pnpm test:soc` fails if an
  application server bound to a lab is already on port 3100 (it needs Playwright's own server).
  **Incident lifecycle scenario W is intermittent**: Day 29 it failed one UI check on a stack that held
  attack-simulation data and then passed 18 of 18 on a fresh stack; Day 30 it failed on one fresh stack
  (`soclite-d30c`: 14 passed, 1 failed, 3 not run) and passed 18 of 18 on the next. The one captured failure was
  "UI: the analyst's note and assignee are visible". The incident page renders its heading from the incident
  query and its timeline from a separate query, and the spec reads the page text as soon as the heading
  appears, so it can read before the timeline arrives. That is the likely cause; it is not proven for the
  `soclite-d30c` failure, whose detail was not saved. The product behaviour is correct (the timeline shows the
  note; screenshots `14` and `17`).
- **Impact.** Misleading red results if the instructions are not followed; one scenario can fail on a good stack.
- **Status.** Confirmed as intermittent. The spec belongs to the APORIA repository and was not modified.
- **Improvement.** In APORIA, wait for the timeline before reading it, order the analyst-UI spec after the
  simulation, and let the suites create their own data.

## 19. MongoDB's root filesystem is writable and the container starts as root

- **What.** In Compose the backend and frontend run with a read-only root filesystem as non-root users, but
  MongoDB does not: its root filesystem is writable, it starts as root, drops to `mongodb`, and keeps five
  capabilities (`CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE`, `FOWNER`) besides `no-new-privileges`. It is
  reachable only on the internal `data` network and requires authentication (verified on Day 30). Earlier
  documents implied all three containers were read-only; this was corrected on Day 30.
- **Impact.** A compromised MongoDB container has a weaker boundary than the other two.
- **Status.** Confirmed (`docker inspect` and a write test).
- **Improvement.** Run MongoDB as `mongodb` with a read-only root and writable data, config and temp mounts;
  this needs testing and was not attempted during stabilisation.

## 20. Python dependency audit was not re-run on Day 30

- **What.** `pip-audit` was clean on Day 29. On Day 30 it could not be run (the sandbox blocked fetching it as a
  one-off tool and the block was not worked around). `npm audit` was re-run: 0 production findings and one low
  transitive development finding. The Python lockfiles and manifests are byte-identical to the Day 29
  baseline.
- **Impact.** A vulnerability published since Day 29 would not be reported.
- **Status.** Confirmed.
- **Improvement.** Run `pip-audit` in CI against the locked requirements before any release.

## 21. The demonstration uses synthetic, self-generated traffic in a container

- **What.** The collector demonstration ran in an Ubuntu 24.04 container with real systemd, sshd and nginx, but
  the attacker was the same machine talking to its own address (172.24.0.3), the data volume was small
  (about 70 events), and `sudo -l` produced no stored event. APORIA's events came from its test suites.
- **Impact.** The results show that the pipeline works; they say nothing about real attackers, real log volume
  or other platforms.
- **Status.** Confirmed.
- **Improvement.** See future scope.

## 22. Assistive-technology and cross-browser coverage of the sign-in pages (Day 34)

- **What.** The sign-in pages are verified by automated Chromium tests (including emulated forced colours,
  reduced motion and zoom-equivalent viewports), not by people. No screen reader, password manager, Windows
  High Contrast, real browser zoom, Firefox or WebKit run has been done. The checklist is in
  `docs/DAY-34-REPORT.md` section 7.
- **Impact.** Announcement behaviour and autofill in real products are unconfirmed.
- **Status.** Confirmed gap; no defect is known. Day 36 added a Chromium accessibility-tree review and
  tab-order check (not a screen-reader test) and decided not to drive VoiceOver unattended; see
  `docs/DAY-36-REPORT.md` section 4 for exactly what was and was not tested.
- **Improvement.** A manual pass with VoiceOver and NVDA, 1Password/Chrome autofill, and a Firefox/WebKit Playwright project.

## 23. Sign-in throttling and token revocation limits (Day 35)

- **What.** (a) Sign-in throttling is per client address (IPv6 per `/64`). Behind a TLS terminator or CDN that
  nginx is not configured to trust, every client shares one address and one bucket
  ([security.md](security.md#client-address-trusted-proxies-and-rate-limiting)). (b) Logout revokes the refresh
  family, but an access token already issued stays valid until it expires (15 minutes by default). (c) Account
  lockout can be triggered by anyone who knows a username and there is no unlock action; the design options are in
  `docs/DAY-35-LOCKOUT-DESIGN-PROPOSAL.md`. (d) No MFA or password recovery
  (`docs/DAY-35-ADMIN-MFA-DESIGN-NOTE.md`).
- **Impact.** (a) One client can cause `429` for all users; audit addresses are the proxy's. (b) A stolen live token
  is usable for up to 15 minutes after the victim signs out. (c) Temporary denial of service for a named account.
- **Status.** Confirmed in code (`docs/DAY-35-AUTH-SECURITY-REVIEW.md`). (a) is a deployment requirement; (b) is
  pinned by `test_an_issued_access_token_outlives_logout_until_its_own_expiry`; (c) and (d) are product decisions.
- **Improvement.** See the review's prioritized plan. Login CSRF: `POST /auth/login` now also refuses an `Origin` that is present
  and not allow-listed (Day 35). A *missing* `Origin` is deliberately accepted so scripts and tools keep working;
  JSON-only parsing and the CORS preflight remain the independent layers for that case (all pinned by tests).

## 24. Development-only duplicate refresh (409) in the browser console (Day 36)

- **What.** In `npm run dev`, React StrictMode mounts the session provider twice, so two refresh calls race
  on page load; the second is answered `409` ("concurrent") and the existing retry recovers.
- **Impact.** One expected red line in the dev console and backend log. Not present in a production build
  (verified in a `vite preview` run on Day 36). No user-visible effect.
- **Status.** Understood and left as is: changing session-refresh semantics to silence a dev-only message was
  judged riskier than documenting it.
- **Improvement.** Make the refresher registration idempotent under StrictMode.

## Future scope

Not started, in rough order of value for a real deployment:

1. Production foundations: TLS termination, a backup and restore procedure with a tested restore, an
   upgrade and rollback procedure, and a measured deployment on a real host.
2. Load and retention testing at realistic event volumes; resource limits based on the measurements.
3. Test infrastructure: one MongoDB database per test session (limitation 8), the APORIA spec fixes in
   limitation 18, and `pip-audit` plus diagram rendering in CI.
4. Collectors: a journald reader, a VM-based matrix including Rocky Linux with SELinux, and a published
   packaging path.
5. Detection and correlation: account-weighted incident grouping or splitting, per-account thresholds across
   addresses, a cross-account campaign stage, and incident-level recommendations.
6. Hardening: MongoDB read-only root (limitation 19), authentication hardening for the console beyond the
   current controls (for example multi-factor), and email delivery with a documented SMTP reference setup.
