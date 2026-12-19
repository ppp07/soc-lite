# Stage 1 completion: the login experience (Days 31–36)

## 1. Objectives

Give SOC-Lite a trustworthy, accessible sign-in experience: separate analyst and administrator entrances,
honest session handling, role-correct routing, and a verified auth backend, with tests that run in CI.

## 2. Deliverables by day

| Day | Deliverable | Record |
|---|---|---|
| 31 | Audit of the existing auth implementation | `DAY-31-AUTH-AUDIT.md` |
| 32 | Standalone `/login` (analyst) and `/login/admin` pages, outside the app shell | merged in PR #56 |
| 33 | End-to-end auth verification, session-expiry and sign-out behaviour | `DAY-33-AUTH-VERIFICATION.md` |
| 34 | Visual polish, accessibility (44 px targets, announcement order, forced colours), Playwright mocked and real-backend projects in CI | `DAY-34-REPORT.md` |
| 35 | Security review; IPv6 /64 rate-limit buckets; login Origin guard; token-outlives-logout test; trusted-proxy docs; backend CI timeout 45 min; lockout and MFA design proposals (options only) | `DAY-35-REPORT.md`, `DAY-35-AUTH-SECURITY-REVIEW.md`, `DAY-35-LOCKOUT-DESIGN-PROPOSAL.md`, `DAY-35-ADMIN-MFA-DESIGN-NOTE.md` |
| 36 | Full-stack review, live browser verification, full regression, credential-leak regression test, closure docs | `DAY-36-REPORT.md` |

## 3. Final auth architecture

- 15-minute stateless HS256 access token, held in browser memory only.
- Opaque rotating refresh token in an `HttpOnly`, `SameSite=Strict` cookie scoped to `/api/v1/auth`, with a token
  family and reuse detection (reuse revokes the family).
- Roles viewer < analyst < admin, re-read from the database on every request. `tokens_valid_from` invalidates
  access tokens on password change, deactivation and reactivation.
- Argon2id password hashing; lockout after 5 failures for 15 minutes; login limiter 10/min and refresh limiter
  30/min per client, with IPv6 grouped by /64.
- `POST /auth/login` refuses a present, untrusted `Origin` (403, audited, not counted toward lockout).
- `/login/admin` is a UX entrance, not a security boundary: a non-admin who signs in there is signed out and
  revoked, and the page reports revocation only when the server confirmed it.
- Frontend route guards shape navigation only; every authorization decision is enforced by the API.

## 4. Capabilities by role

| Role | Can | Cannot |
|---|---|---|
| Viewer | read dashboards, alerts, incidents and other read pages | any write; Sources, Audit, Admin |
| Analyst | everything a viewer can, plus triage and workflow writes | Admin functions (users, roles, sessions) |
| Admin | everything, including user and role administration | nothing beyond product scope |

(The authoritative matrix is `test_full_rbac_inventory`.)

## 5. Security controls

Short-lived in-memory access token; HttpOnly strict cookie; rotation and reuse detection; per-request role lookup;
revocation on credential or status change; generic login errors; lockout and rate limiting; login Origin guard
plus JSON-only parsing plus CORS preflight; audit logging of denials; no credentials in responses, console or
logs (browser regression test added Day 36). Details: `docs/security.md` section 3.

## 6. Test coverage and results

Counts at Day 36 (details and the full table in `DAY-36-REPORT.md` section 6): backend 1959 passed, 96% coverage, 21m37s;
frontend Vitest 834; Playwright 46 mocked and 23 real-backend; collector 57 contract and 1229 unit/process tests;
linters, type checks and build clean; gitleaks clean on `main` history. CI runs backend, collector, frontend,
e2e-mocked, e2e-real, docker and secrets jobs.

## 7. Browser and accessibility verification

Performed: real Chromium walkthrough of the production build (39/39), accessibility-tree and tab-order review,
emulated zoom, forced colours and reduced motion. **Not performed:** VoiceOver, NVDA, Windows High Contrast,
password managers, real browser zoom, Firefox, WebKit. Nothing in this list is claimed as passed.

## 8. Known limitations

`docs/KNOWN-LIMITATIONS.md`, notably: 22 (assistive-technology and cross-browser gaps), 23 (shared-proxy rate
limiting, access token usable up to 15 minutes after logout, temporary account lockout by a third party, no MFA or
password recovery), 24 (dev-only duplicate refresh 409).

## 9. Deferred improvements (not implemented)

Admin MFA, password recovery, lockout redesign, global access-token revocation, a manual screen-reader pass,
Firefox/WebKit Playwright projects. Options are written up in the Day 35 design documents.

## 10. Stage 2 readiness

Stage 1 exit criteria are met: the auth flow is reviewed, tested in a real browser against the real backend, and
documented, with the gaps above stated openly. Stage 2 has not been started.
