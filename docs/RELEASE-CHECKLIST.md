# Release checklist (Day 29)

For the Day 30 local demonstration or evaluation release of SOC-Lite. It is **not** a production
deployment checklist: no production deployment was performed or verified.

Every item carries one label:

- **Verified**: checked on Day 29 and the evidence is named.
- **Requires configuration**: works once the operator supplies a value; the check is on the operator.
- **Not verified**: not exercised on Day 29. Do not assume it works.
- **Blocked**: cannot be done in the current repository or environment.

## 1. Prerequisites

| Item | Label | Note |
|---|---|---|
| Docker Engine with Compose v2 and about 2 GB free for the stack | Verified | Docker 29.9.3; stack used about 200 MB at rest |
| 6 GB Docker VM memory to run the full integration suite on one machine | Requires configuration | Or run in chunks, see [KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md) item 8 |
| `uv` (Python 3.12+), Node 22+ for local development and tests | Verified | Used for every test run |
| A clean checkout of the release commit | Requires configuration | Day 30 selects it |

## 2. Environment configuration

| Item | Label | Note |
|---|---|---|
| `cp .env.example .env`; set Mongo passwords and `SOC_JWT_SECRET` (32+ characters) | Requires configuration | Compose refuses to start without them (`docker compose config` fails on missing variables) |
| `SOC_CORS_ALLOWED_ORIGINS` is correct for the UI origin | Verified | The Compose default now derives from `FRONTEND_PORT`; login, reload, protected routes and logout verified in a browser; an unlisted origin is rejected |
| `SOC_LOG_JSON`, detection interval and correlation defaults agree between code, example and Compose | Verified | `backend/tests/unit/test_deployment_defaults.py`; the code defaults differ on purpose and are documented |
| Real secrets are kept out of git | Verified | gitleaks on the working tree finds only ignored local files; the history scan reports two synthetic fixture strings in an old collector test commit (see the report) |
| Production environment values (`SOC_ENVIRONMENT=production`, HTTPS origins) | Not verified | |

## 3. Database setup

| Item | Label | Note |
|---|---|---|
| MongoDB 8 starts with authentication and an application user limited to `readWrite` | Verified | Compose with a fresh volume |
| Indexes are created at start-up and the readiness check passes | Verified | `/ready` on the backend; not reachable through nginx |
| Data survives a backend and MongoDB restart | Verified | Counts identical across two restarts |
| A managed or replicated MongoDB | Not verified | |

## 4. Docker and Compose

| Item | Label | Note |
|---|---|---|
| `docker compose config --quiet` passes | Verified | |
| Backend and frontend images build | Verified | The CI recipe, local tags |
| `nginx -t` on the shipped configuration | Verified | In the frontend image |
| Only the frontend is published, on `127.0.0.1:${FRONTEND_PORT:-8080}`; Mongo and the backend are on internal networks | Verified | `docker compose config` and `docker port` |
| Backend and frontend: read-only root, all capabilities dropped, `no-new-privileges`, non-root users (10001, 101) | Verified | |
| MongoDB: `no-new-privileges`, capabilities limited to five needed to drop from root to `mongodb`; **root filesystem is writable** and the container starts as root | Verified | Corrected on Day 30; earlier wording implied read-only for all three |
| Healthchecks and `restart: unless-stopped` | Verified | In-container SIGTERM restarts the backend; `docker kill` is treated by Docker as a manual stop |
| Memory and CPU limits | Not verified | None are set |
| Security headers | Verified | Present on the nginx responses |

## 5. Authentication setup

| Item | Label | Note |
|---|---|---|
| First administrator created with `python -m app.cli create-user` | Verified | Used to build the lab |
| Login, session persistence across reload, protected routes, logout | Verified | Browser run against the Compose stack |
| Unauthenticated API calls are refused (401) and role limits apply | Verified | Probed on events, alerts, incidents, users, audit, rules, dashboard |
| Password policy and lockout | Verified | Backend test suite |
| TLS and `Secure` cookies | Not verified | Plain HTTP on loopback only |

## 6. Collector setup

| Item | Label | Note |
|---|---|---|
| Install from the wheel, unprivileged user, state directory | Verified | Ubuntu 24.04 container, `collector/lab/systemd/validate.sh` |
| systemd unit: starts, enabled, restarts after `SIGKILL`, stays stopped after exit 5, clean stop | Verified | 24 checks in a real systemd container; not a booted VM |
| Events from sudo/PAM and sshd-formatted lines reach SOC-Lite | Verified | sshd lines were synthetic (`logger`) |
| Rocky Linux, SELinux, journald-only hosts | Not verified | |
| Collector API key stored in a mode 0600/0640 file | Requires configuration | |

## 7. Ingestion configuration

| Item | Label | Note |
|---|---|---|
| Create a source and an ingestion key; the key is shown once | Verified | |
| A wrong or missing key gives 401; a valid key is accepted | Verified | |
| Contract tests for the e-commerce and collector producers | Verified | 57 collector contract tests; integration suites |
| APORIA integration against the isolated stack | Verified | `test:soc`, attack simulation, lifecycle, final demo |

## 8. Detection execution

| Item | Label | Note |
|---|---|---|
| 22 rules registered; 16 on by default, 6 off | Verified | Matches `docs/detection-rules.md` |
| Compose runs detection every 60 s and correlates incidents | Verified | Runtime run |
| Native runs need `python -m app.cli detect` or an interval | Requires configuration | Code default is 0 |
| Optional rules (long-horizon, geo, server errors) | Requires configuration | Geo rules need a GeoIP database |

## 9. Health verification

| Item | Label | Note |
|---|---|---|
| `/health` and `/api/v1/health` return `ok` through nginx | Verified | |
| `/api/v1/ready` through nginx | Blocked | 404 by design of the nginx config; use the backend |
| Collector `status` exit codes | Verified | |

## 10. Backup

| Item | Label | Note |
|---|---|---|
| `mongodump` of the application database and the `mongo-data` volume | Not verified | No procedure or script is provided |
| Restore into an empty volume | Not verified | |

## 11. Rollback

| Item | Label | Note |
|---|---|---|
| Re-run the previous commit's `docker compose up -d --build` | Not verified | No schema migrations exist; indexes are created idempotently, but a downgrade was not tested |
| Revert the release commits | Verified | Day 29 work is in separate local commits |

## 12. Security checks

| Item | Label | Note |
|---|---|---|
| `pip-audit` on the backend | Verified on Day 29; **not re-run on Day 30** | Clean on Day 29; the lockfiles are unchanged since, but the tool could not be run again (limitation 20) |
| `npm audit` on the frontend | Verified | 0 production findings; 1 low transitive development finding (`minimatch`) |
| Secret scan | Verified | See section 2 |
| Error responses carry no stack traces | Verified | 404, 422 and malformed JSON probed |
| CORS rejection, CSRF guard on refresh/logout | Verified | |
| Sensitive data not logged; no personal data in e-commerce events | Verified | APORIA `test:soc` checks |
| Penetration test, HTTPS hardening, WAF | Not verified | |

## 13. Smoke tests (about 10 minutes)

1. `docker compose up -d --build`; wait for all services `healthy`.
2. Open `http://127.0.0.1:8080`, sign in, reload the page (still signed in), sign out.
3. Create a source and key; post one event with `curl`; see it in the Events page.
4. Run the APORIA final demo (`docs/FINAL-DEMO-SCRIPT.md` in the APORIA repository) or the lifecycle suite
   on a fresh stack: attack, alert, incident, investigate, resolve.
5. `docker compose restart backend mongo`; confirm the data is still there.

Label: **Verified** (each step was run on Day 29; step 4 as the Playwright suites).

## 13a. Known limitations

Read [KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md). None of the 21 entries blocks the local demonstration;
items 11, 12 and 17 block any production use.

## 14. Sign-off

| Role | Name | Date | Decision |
|---|---|---|---|
| Engineer | | | |
| Reviewer | | | |

Blank by design: Day 29 does not sign off a release.
