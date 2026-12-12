# SOC-Lite: evaluation presentation

Slides are separated by `---`. Each slide has the on-screen content, then **Speaker notes**. Screenshots are
real captures from the Day 30 run ([evidence index](../day-30-evidence/README.md)). Suggested length: 15 to 20
minutes plus questions. Every number comes from [FINAL-SYSTEM-VERIFICATION-REPORT.md](../FINAL-SYSTEM-VERIFICATION-REPORT.md).

---

## 1. SOC-Lite: a small Security Operations Center

- Collect security events, detect threats, raise alerts, group them into incidents, show them to an analyst.
- FastAPI, MongoDB, React; Docker Compose; a Linux log collector; an e-commerce application (APORIA) as a
  real event source.
- A learning and demonstration platform. Not a production product.

**Speaker notes.** State the scope up front: simulated response only, local deployment, and that you will show
what was verified and what was not.

---

## 2. The problem and the goals

- Security events are scattered across logs and applications.
- Goal: one place that ingests them, applies detection rules, and lets an analyst investigate.
- Non-goals: blocking attackers, production scale, a commercial SIEM.

**Speaker notes.** Response actions are simulated by design (ADR-0003): nothing blocks an address or disables an
account.

---

## 3. Architecture

- Browser to nginx (frontend) to FastAPI (backend) to MongoDB.
- Three Docker networks: `public` (frontend), `app` (internal), `data` (internal, MongoDB).
- Only the frontend is published, on `127.0.0.1`.
- Event sources post to one ingestion API.

See [ARCHITECTURE-AND-WORKFLOW.md](../ARCHITECTURE-AND-WORKFLOW.md).

**Speaker notes.** Verified on the running stack: backend and MongoDB publish nothing; the frontend cannot
reach MongoDB; MongoDB refuses unauthenticated reads. The diagrams in the documents are syntax-checked only.

---

## 4. The workflow

Collect, ingest, detect, alert, correlate, investigate, visualise.

- 22 detection rules (16 on by default), MITRE ATT&CK mapped.
- Detection runs every 60 s in Compose (off by default elsewhere).
- Incidents group alerts that share an IP or account within a time window.

**Speaker notes.** Correlation is deliberately conservative and advisory: the UI says "review before acting".

---

## 5. Fresh deployment

- `docker compose config`, `up --build -d`: three services healthy.
- Administrator created with the documented CLI.
- Login, reload, deep link, logout and protected routes all verified in a browser.

![Login page](../day-30-evidence/01-login.png)

**Speaker notes.** A Day 29 fix made reload keep the session: the Compose CORS default now follows
`FRONTEND_PORT`; before it, a reload signed the user out.

---

## 6. Source 1: the e-commerce application (APORIA)

- Real storefront, authentication, checkout and admin events, pseudonymous account handles, no personal data.
- Final demo against the running stack: 4 of 4 passed.
- A mixed attack by one account became one incident; a bystander was not pulled in.

![Events from the collector and APORIA](../day-30-evidence/10-events-with-collector-and-aporia.png)

**Speaker notes.** APORIA is a separate repository and was not modified.

---

## 7. Source 2: Linux SSH and nginx logs

- Collector installed from a wheel under systemd, as an unprivileged user.
- Traffic: 12 failed SSH logins then a success; about 35 nginx probing requests.
- Result: 50 events sent, 0 rejected.

**Speaker notes.** Real systemd, sshd and nginx in a container; the "attacker" is the same machine talking to
its own address. Not a VM, not real internet traffic.

---

## 8. Detection and alerts

- `auth.repeated_failed_login` (medium), `auth.success_after_failures` (high), `web.suspicious_requests`
  (medium), `web.not_found_scan` (low).
- They appeared on the scheduled run, with no manual trigger.

![Alerts](../day-30-evidence/11-alerts.png)

**Speaker notes.** Thresholds are the defaults; none was changed for the demonstration.

---

## 9. One incident from four alerts

- Grouped automatically: shared IP 172.24.0.3 and account `demo`.
- Each alert shows why it joined.

![Incident INC-0002](../day-30-evidence/14-incident-INC-0002-investigating.png)

**Speaker notes.** Point at "Why these alerts are grouped" and the timeline.

---

## 10. Investigation lifecycle

Open, investigating, contained, resolved, closed (reopen is possible).

- Assignment, notes, mandatory resolution and closure details, a full timeline.
- Mean time to resolve is computed from resolved incidents.

![Closed incident](../day-30-evidence/17-incident-INC-0002-closed.png)

**Speaker notes.** The APORIA lifecycle suite covers 18 scenarios including reopen: 18 of 18 on a fresh stack.

---

## 11. Dashboard

- 69 events, 7 open alerts, 1 open incident; severities 0 / 1 / 4 / 2; top IP 172.24.0.3.
- Every value equals the API's.

![Dashboard](../day-30-evidence/18-dashboard-final.png)

---

## 12. How well was it tested

| Suite | Result |
|---|---|
| Backend unit + integration | 1109 + 797 passed, 96% coverage |
| Collector | 1229 unit/process + 57 contract passed (a start-up race in the tests was found and fixed) |
| Frontend | 770 passed, 92.95% statement coverage |
| APORIA (real stack) | final demo 4/4, attack 18 scenarios, lifecycle 18/18 |
| APORIA (mock-based) | test:soc 6, journeys 57, e2e 127 |

**Speaker notes.** Distinguish real-stack from mock-based tests. Disclose: lifecycle scenario W is intermittent
(failed on 1 of 3 fresh stacks; likely a spec race, not proven); the attack analyst-UI spec runs before data
exists and fails once; `pip-audit` was not re-run on Day 30.

---

## 13. Security posture (verified, with caveats)

- Authentication with refresh cookies, CSRF and origin checks, 401 on every protected route, no stack traces.
- Backend and frontend: read-only root, non-root, no capabilities, `no-new-privileges`.
- **MongoDB's root filesystem is writable** and it starts as root before dropping privileges.
- Security headers present; **no HTTPS, no HSTS**.

**Speaker notes.** The writable MongoDB root was found on Day 30 and the documents were corrected.

---

## 14. Limitations (honest)

- Plain HTTP; no backup or rollback procedure; no verified production deployment; no scale test.
- Incidents can merge accounts behind one IP; thresholds are per IP; no cross-account campaigns.
- Outside Compose, detection is on demand.
- Demonstration traffic was synthetic and self-generated.

Full list: [KNOWN-LIMITATIONS.md](../KNOWN-LIMITATIONS.md) (21 items).

---

## 15. Future scope

1. TLS, backup and restore, rollback, a measured real deployment.
2. Load and retention testing.
3. Test infrastructure and CI: MongoDB reuse, `pip-audit`, diagram rendering.
4. Collectors: journald, a VM matrix, packaging.
5. Better correlation and incident recommendations.

---

## 16. Questions

Likely questions and where the answer is:

- Is it production ready? No. See slide 14 and the verification report, section 9.
- What did you not test? Verification report, section 9.
- How do I run it? [DEMO-EXECUTION-CHECKLIST.md](../DEMO-EXECUTION-CHECKLIST.md) and [setup.md](../setup.md).
- What went wrong? Verification report, section 6.
