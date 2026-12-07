# Day 19 demonstration report: SOC-Lite against real Linux and nginx activity

Reproduction steps are in [day19-demonstration-guide.md](day19-demonstration-guide.md). Machine-readable
evidence is in [`day19-evidence/evidence.json`](day19-evidence/evidence.json) and 19 screenshots are in
[`day19-evidence/screenshots/`](day19-evidence/screenshots/).

**What this is.** A controlled lab in which real `sshd`, `sudo`, PAM, `rsyslog` and nginx, running in Ubuntu
24.04 containers, produce real log lines; the real collector ships them over TLS to the real backend; and
SOC-Lite detects, correlates, and runs a simulated response that is approved and audited. **What it is not.**
It is not production readiness, not a real-world detection rate and not a security assessment of any
real system. Everything ran on one Mac in disposable containers; nothing left the lab network.

Reference run: 2026-12-07, evidence generated 12:56:45 UTC. Result: **6 of 6 scenarios passed, 65 of 65
checks passed**, in one uninterrupted run on a freshly built lab. Each check is computed from an observed API
result; none is asserted from memory.

## 1. Environment and safety

Nine disposable containers on one private network (`soccollab-net`): MongoDB 7 on tmpfs, the real backend
image, a TLS terminator, an Ubuntu SSH target, an nginx host, a benign client, two attackers, and the real
frontend. Every resource carried `com.soc-lite.lab=day19`. Only the frontend was published, on
`127.0.0.1:19080`. After `down`: no Day 19 containers or networks remained, the comparison of all non-lab
Docker resources reported **unchanged**, and the existing `soc-lite-*` stack kept running (up 20 hours, port
8080 answering throughout). No volume was created or deleted. Credentials were random per run, held in a
0600 state file, never printed, and deleted at teardown. The evidence contains no password, token or API key
(the audit trail is stored sanitised, and the final evidence file was scanned for credential-shaped strings: demo passwords, API keys, JWTs, bearer values and secret-named fields; none found). The screenshots are taken after sign-in or before typing and were spot-checked, not scanned.

Reused as-is: the Day 12 and 13 collector lab (real services, the guard, the images), the real collector, the
real backend, the Day 17 playbooks. Added: an operator CLI (`tests.lab.day19`), the scenarios, a browser
script, and two small backward-compatible edits to the lab (a third allowed label value, and optional
parameters on `start_core`). The existing lab's isolation tests still pass.

## 2. Scenario results

| | Scenario | Checks | Verdict |
|---|---|---|---|
| A | Normal activity | 7 | passed |
| B | Authentication attacks | 8 | passed |
| C | Web attacks | 8 | passed |
| D | GeoIP (synthetic) and missing database | 7 | passed |
| E | Incident correlation | 11 | passed |
| F | Simulated response | 24 | passed |

### A. Normal activity (no inappropriate alerts)

A benign client made two real SSH password logins; a user ran two real `sudo` commands; the client sent 7
HTTP requests (five 200, one 301, one 404). Result: the backend holds 2 successful `ssh_login` events (event
ids `6b16ad0e909784078f5a0057`, `...58`), 2 `sudo_command` events and exactly **one** web event, the 404.
Detection ran over 19 events with no rule errors and **created no alert**. The web result is the collector's
default policy (`web.emit = "errors"`: only status >= 400 is sent), so the check asserts the backend holds
exactly the error responses, which is also what makes it non-vacuous.

### B. Authentication attacks

From the first attacker (172.20.0.7): 24 wrong passwords, all refused by sshd, then the right password, six
probes of non-existent account names, and three bad `sudo` passwords. The backend held 24 failed-login events
and 6 `ssh_invalid_user` events. Alerts, all attributed to the attacker's address:

| Alert id | Rule | Severity |
|---|---|---|
| `6b16ad2b909784078f5a0078` | `auth.repeated_failed_login` | medium |
| `6b16ad2b909784078f5a0079` | `auth.brute_force` | high |
| `6b16ad49909784078f5a0089` | `auth.success_after_failures` | high |

### C. Web attacks

From the first attacker: path-traversal, secret-file and probe requests with scanner user agents, and 30
distinct missing paths (48 events reached the backend: 3 x 400, 45 x 404). From the second attacker: 25 requests
that nginx answered 502. `web.server_errors` is off by default; the demonstration enabled it through the
admin API (a switch, not a threshold change).

| Alert id | Rule | Severity | Address |
|---|---|---|---|
| `6b16ad4c909784078f5a00d5` | `web.suspicious_requests` | medium | 172.20.0.7 |
| `6b16ad4c909784078f5a00d6` | `web.not_found_scan` | low | 172.20.0.7 |
| `6b16ad4c909784078f5a00d7` | `web.server_errors` | low | 172.20.0.8 |

### D. GeoIP

1. **No database.** With both geo rules enabled and no GeoIP file, the detection run reported each as
   `geoip_unavailable` in `rules_skipped`: skipped visibly, not silently idle, no alert.
2. **Synthetic database.** The backend container was re-created with a read-only synthetic database mounted
   (MongoDB untouched). Four SSH lines were written through the target's real syslog daemon and shipped by the
   real collector: one account logging in from a London key then a Tokyo key seconds later, and a control
   account logging in twice from London. Result: alert `6b16ad56c4a0719c2289b43a` (medium) "logins from GB and
   JP 0 min apart (~9559 km)", `max_speed_kmh` 900, for the first account only; **nothing** for the control.

Limits, stated plainly: the four lines are **injected through syslog, not real SSH sessions**, because a
private lab network cannot produce public source addresses. The addresses are only lookup keys into a database
whose places are **invented**, so this demonstrates the rule logic and enrichment path, **not geographic
accuracy**. No address was sent to any lookup service (the backend has no such code path; the database is a
local file). `auth.new_country_login` was **not demonstrated**: it needs about six days of login history for a
baseline, which cannot be generated honestly in one session; it is covered by the backend integration tests
with seeded history.

### E. Incident correlation

Correlation was triggered through the admin API (`POST /incidents/correlate`; automatic correlation was left
off in the lab backend so the run is explicit). It considered 7 alerts, created **1 incident**, attached 0,
left **2 ungrouped**, and reported 0 errors and 0 conflicts.

- **Related:** incident `INC-0001` (id `6b16ad59c4a0719c2289b43c`), high, P2, origin `auto`, 5 alerts:
  `auth.brute_force`, `auth.repeated_failed_login`, `auth.success_after_failures`, `web.not_found_scan`,
  `web.suspicious_requests`. Authentication and web alerts are in the same incident because they share the
  source address. Each has a stored explanation (role seed, related or supporting, matched alert, shared
  signals of type `source_ip` and `account`, gap in seconds). The UI shows it under "Why these alerts are
  grouped". The timeline records the creation.
- **Unrelated:** the medium `auth.impossible_travel` alert and the low `web.server_errors` alert (different
  address, different account) stayed out of the incident and out of any incident. This follows
  [ADR-0018](adr/0018-incident-auto-grouping.md): a lone alert starts an incident only if it is core and at least
  high. The low `web.not_found_scan` alert is "supporting" and was grouped because it shares the attacker's
  address with core alerts.
- Running correlation a second time created nothing.

### F. Simulated response

Playbook "Contain a brute-force source" v1 on `INC-0001`; execution `RSP-000001`
(id `6b16ad5ec4a0719c2289b453`):

1. A viewer requesting a run: **403**. An analyst requesting: **201**, status `pending_approval`.
2. The analyst approving: **403**. The analyst running the unapproved request: refused.
3. A different administrator approving: **200**, status `approved`.
4. The administrator requesting a second playbook and approving **their own** request: refused (four-eyes),
   recorded as `authz.denied`; rejecting it **requires a note** and then succeeds (`RSP-000002`).
5. The analyst running the approved execution: **200**, `completed`, 3 of 3 steps:
   `collect_evidence` ("Summarised 5 linked alert(s) and 148 referenced event(s). No raw log content is
   copied."), `block_ip` ("Simulated: would block 0 of 1 source IP address(es) for 60 minutes."),
   `notify_analyst` ("Simulated: would notify on-call analysts (simulated roster) via in_app. No message was
   sent."). The record and every step result carry `simulated: true` and `real_world_effect: "none"`.
6. **No real-world effect, verified on the target:** after the simulated block, the attacker's address could
   **still log in over SSH**, and after the simulated account step, `passwd -S` still showed the account as
   usable (status `P`).
7. **Audit:** `response.request`, `response.approve`, `response.run` and `response.finish` for the execution,
   plus `playbook.create`, `incident.correlate`, `incident.auto_create`, `authz.denied` and the rest of the
   workflow, all visible on the Audit page. The audit data held no password, token or key.

The `block_ip` step reported "would block **0**" because **every address in the lab is private** and the
simulated action never lists private addresses as blockable (`not_blockable`, "private (internal) address").
So this run demonstrates the guard, not a positive would-block; that path is covered by the Day 17 backend
tests. My probe of the target's firewall returned only "iptables: not found / nft: not found" (the lab image has
no firewall tooling), so it proves nothing and is not relied on; the SSH and `passwd` checks are the evidence.

## 3. Frontend, against the real backend

Driven with `playwright-cli` through the real UI at desktop (1440 x 900) and mobile (390 x 844). Pages
captured: login, Events, Rules, Sources (two collectors, 74 and 47 events accepted, 0 rejected, 0 failed, no
key values shown), Incidents, the incident page with the correlation explanation, the Response list, an
execution awaiting approval, approved, and completed with step results and the "Simulation only" banner, the
incident after the response, and Audit; plus Events, Incidents, an incident, an execution and Audit on mobile.

The request, approval and run were performed **in the UI by three different accounts** (analyst, then
administrator, then analyst); the three calls returned 201, 200 and 200, and the script aborts on anything
else. On the incident page the analyst saw no Approve control, and the API refused an analyst's approval (403, scenario F). Across the whole walkthrough: **no JavaScript dialogs, no console
errors** (apart from the expected 401 from `/auth/refresh` on a cold load with no session), and **no horizontal
overflow** on mobile. The audit trail shows `auth.refresh.failure` rows; they come from cold page loads and
sign-outs and are expected noise.

## 4. Defects found and fixed

| Finding | Severity | Fix |
|---|---|---|
| The top bar labelled the **Response** and **ML** pages "Sample data" although they show real backend data (the route allow-list in `Topbar.tsx` was never updated for the Day 17 Response pages and the ML page) | Low (misleading label) | Routes added; 6 regression tests, which fail if the fix is reverted. Verified in the live UI |

No security finding. Mistakes in my own demonstration scripts were found and fixed during development and are
reported for transparency: a wrong request field for the reject call (the API correctly returned 422); two
checks that were silently skipped when a precondition was missing (now they create their own precondition or
fail); and a 409 in a dry run, which was the duplicate-active-run guard refusing a leftover request (the script
now aborts on any unexpected status). The reference run is a fresh lab, not those dry runs.

## 5. Observations and limitations

- **Account targets are not validated.** The simulated "disable account" step said it would disable 7
  accounts: the one real victim plus the six made-up names the attacker probed. Targets come from the
  incident's alerts and are not checked against an identity source. Harmless while everything is simulated;
  documented in [response-playbooks.md](response-playbooks.md). A real action layer would have to validate
  targets first.
- The collector's default emits only error responses, so ordinary 200s never reach SOC-Lite.
- `sudo` events carry the target host's own address as their source, not a client address.
- The dashboard page still uses simulated data (and says so); it is outside this demonstration.
- One Ubuntu target and one nginx host, on a Docker VM; not bare metal, no journald, no SELinux. The Day 12 and
  13 labs cover Rocky Linux and the failure modes (rotation, restarts, TLS failure, backend outage).
- Timings in the evidence are lab timings on one machine. Lab results do not establish detection rates or
  production readiness.

## 6. Completion criteria

| Criterion | Result |
|---|---|
| Real Linux and nginx collector paths demonstrated | yes (A to C) |
| At least one authentication detection verified | yes (three) |
| At least one web detection verified | yes (three) |
| GeoIP demonstrated or its limits recorded | both: skipped-without-database and synthetic-database path shown; limits and the undemonstrated new-country rule recorded |
| Incident correlation demonstrated | yes, with related and unrelated alerts |
| A simulated response playbook completes | yes, with approval, four-eyes and reject paths |
| Audit history records the workflow | yes |
| Evidence and a reproducible guide produced | yes |
| Cleanup affects only Day 19 resources | yes, verified |

## 7. Verification of the code touched

Frontend: 768 tests passed (50 files), eslint, `tsc -b` and the build clean. Collector: ruff, format and mypy
clean over all of `collector/`; the existing lab isolation tests (3) passed after the lab edits. The backend
was not changed. The full backend and collector suites were last run on Day 18 and not repeated.
