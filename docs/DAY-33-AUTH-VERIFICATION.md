# Day 33 — Real authentication verification, logout reliability, regression hardening

Branch `feat/day-32-standalone-login` (work uncommitted). Follows [DAY-31-AUTH-AUDIT.md](DAY-31-AUTH-AUDIT.md) and the Day 32 standalone sign-in pages.

Results are labelled by what actually ran. **Mocked** = the test answers every `/api` call. **Real backend** = the real FastAPI app, a throwaway MongoDB, seeded disposable accounts, real cookies.

## 1. How the real backend was exercised safely

- `scripts/e2e-real-backend.sh` starts `scripts/e2e-backend.py`, which runs the real app against the **throwaway MongoDB** from `scripts/test-mongo.sh` (loopback `:27018`). It refuses a non-loopback `TEST_MONGODB_URI`, creates a uniquely named `soclite_e2e_*` database, seeds seven disposable accounts (viewer, analyst, a second analyst, admin, two accounts used to expire sessions, one used for lockout) with **random per-run passwords** in a `0600` temp file, and drops the database and the file on exit.
- Settings are built explicitly with `_env_file=None`: **no `.env` is read**. The Compose stack on `:8080` was not touched. Rate limiting and lockout stay on; only the per-IP ceilings are raised so one browser suite is not throttled.
- No passwords, cookies, tokens or secrets are printed, logged or attached to reports.
- Cleanup was verified after the final runs: 0 leftover `soclite_e2e_*` databases, no credentials file, nothing listening on the harness ports. (An earlier cleanup defect, uvicorn re-raising SIGTERM past `finally`, left five of the harness's own databases; they were dropped and the harness fixed.)

## 2. Real-backend results (Playwright, project `real-backend`): 21 passed

| Area | Verified against the real server |
|---|---|
| Anonymous | Protected page → `/login`, sign-in returns to it; API 401 on `/users`, `/audit`, `/alerts`, `/auth/me`; wrong password gives only the generic message and no refresh cookie; an account locked by 5 failures still gets the generic message with the right password |
| Analyst | Login → `/dashboard`; reload restores the session from the real cookie; sign-out clears the cookie and shows the signed-out notice; back button never reveals protected pages; direct `/admin` and `/audit` show the 403 view and **make no admin API call**; API: `/users`, `/audit`, `/api-keys` and `POST /users` → 403, `/sources` and `/users/assignable` → 200 |
| Viewer | Login → `/dashboard`; Sources hidden; `/admin`, `/audit`, `/sources` → Access denied; API: alerts 200; users, audit, sources 403; `POST /incidents` 403; `/login` while signed in → `/dashboard` |
| Admin | `/login/admin` → `/admin`; `/audit` loads real data and survives reload; API: users, audit, api-keys, sources → 200; sign-out returns to `/login/admin`; an admin signing in at `/login` also lands on `/admin` |
| Wrong portal (analyst and viewer) | The real login returns 200 and starts a refresh family; the real `POST /auth/logout` returns 204 with the CSRF header; the page shows the message; the browser holds no refresh cookie; **the cookie value the login issued is then refused by the real `/auth/refresh` (401): the family is revoked**; the audit log has an `auth.logout` record for that account |
| Wrong portal, failed revocation (real backend + **injected fault**: the logout request is aborted) | The page says it **could not confirm** and does not claim sign-out; no form is offered; the server **still honours** the refresh family (proved with a real refresh, which rotates it); after "Try sign-out again" succeeds, the rotated token is refused too |
| Session expiry | The admin API deactivates the account, the next click gets a real 401, refresh is refused, the user lands on the correct sign-in with "Your session has ended…". An analyst returns to the analyst page; an administrator to `/login/admin`. The same person resumes the page they were on; **a different person does not inherit it** |
| Not-found | Signed out: standalone page with a link to sign in. Signed in: the shell is kept |

## 3. Mocked results

- **Playwright, project `mocked`: 28 passed.** Responsive layouts of both pages at 1440, 1024, 768, 390 and 320 px (no horizontal overflow, controls within the viewport, 36 px minimum height); Tab order and visible focus ring; keyboard-only sign-in with Enter; show-password toggle by keyboard; validation focus and descriptions; alert and busy-state exposure; one `h1` and the expected landmarks; reduced motion (animation and transition durations collapse); the wrong-portal acknowledged and not-acknowledged states and retry; signed-out and signed-in not-found.
- **Vitest (jsdom, mocked API): 834 passed in 53 files** (22 new this day: 18 in `SessionLifecycle.test.tsx`, 4 in `routes.test.tsx`).

## 4. Backend

No backend code changed. Existing backend tests run against the real throwaway MongoDB: `test_auth_flow`, `test_refresh_tokens`, `test_full_rbac_inventory`, `test_route_security`, plus `test_security` and `test_ratelimit_roles_audit` units: **106 passed**. The full backend suite was not run.

## 5. Changes this day

- **Logout reliability.** `api/auth.ts` gains `logoutConfirmed()` (true only on a server 204); `logout()` keeps its best-effort contract. A wrong-portal sign-in clears local state regardless, but reports whether revocation was acknowledged. If not: honest warning, **no form** (so nobody signs in on top of a live session), "Try sign-out again" (focused), and an explicit "Continue without confirming".
- **Session-ended notice.** Router state carries a validated `reason` (`expired` | `signed-out`), read field by field; unknown values are ignored. Expired administrators return to `/login/admin`. A wanted page is honoured only for the same user ID (the administrator entrance only when resuming an expired session of the same administrator).
- **Signed-out 404.** One catch-all route, two presentations: the shell for signed-in users, a standalone page (no navigation, link to `/login`) otherwise, with a loading state while a reload is resolved. No duplicate route definitions.
- **Playwright** added as a pinned dev dependency (`@playwright/test` 1.66.0), with `e2e/` specs, `npm run e2e` (mocked) and `npm run e2e:real`.
- **`DESIGN.md`** is now tracked. The single-file ignore rule was removed rather than force-adding past it (it was already specific, and its "third-party, licence unverified" reason no longer applies to the rewritten document). No broad ignore rule changed. Playwright output directories were added to `.gitignore`.

## 6. Accessibility review

Checked by test: keyboard order, visible 2 px focus ring, focus placement after validation and failure, the password toggle (fixed accessible name, state in `aria-pressed`), `role="alert"` for errors, `role="status"` for notices, `aria-busy`, one `h1`, landmarks (`main`, `complementary`; no `banner`/`navigation` on the sign-in pages), reduced motion, text contrast (existing token contrast tests, including the new panel colours), reflow down to 320 px.

**Not done / needs a person:** no automated accessibility engine (axe) is installed, and none was added. Manual screen-reader testing (VoiceOver, NVDA) is still needed for: whether the `role="status"` notice is announced when the page loads already containing it (heading focus may mask it), announcement order when the wrong-portal warning replaces the form, password-manager behaviour with the show/hide toggle, forced-colors mode, and 200% to 400% zoom.

## 7. Findings and remaining risks

- A flaky unit test (`an expired viewer session…`) was diagnosed rather than retried: a still-in-flight refresh from the previous test consumed the handler's single "restore" success. It was test pollution, not an app defect (a visitor with no session correctly gets no notice). Fixed by limiting the doomed-session 401s to that session's token; 35 consecutive clean runs of the file afterwards (it failed in roughly 1 run in 5 before).
- The server rejects any token issued in the same whole second as a reactivation (documented, fail-closed). Real-backend tests wait 1.1 s after reactivating an account.
- A reload after the refresh cookie has already expired shows the plain sign-in page, not the "session ended" notice: the browser cannot tell "never signed in" from "expired while closed".
- Still open from Day 31: per-IP limiter behind NAT/CDN, lockout of the only admin, no MFA or password recovery, no HSTS in the repo's nginx config, access tokens are not individually revocable (a wrong-portal user's access token lives to its 15-minute expiry, though the UI discards it and the refresh family is revoked).
- Stable Playwright 1.66.0 pins Chromium build 1259; this machine has 1255. Runs used `E2E_CHROMIUM_PATH`; other machines should run `npx playwright install chromium`.
