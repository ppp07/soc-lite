# Day 36 report: Stage 1 closure

Scope: verify the whole login experience end to end, close Stage 1, and change as little code as possible.
Stage 2 was not started. MFA, password recovery, lockout redesign and global access-token revocation remain
deferred (see `docs/STAGE-1-COMPLETION.md`).

## 1. Starting state

- PR #56 (Days 32–35) was already merged: `origin/main` = `e6dc7d8`. Local `main` was fast-forwarded to it with a
  clean tree. Work happened on `feat/day-36-stage-1-closure`, branched from that commit.
- The user's Compose stack (:8080) and the throwaway test MongoDB (127.0.0.1:27018) were left running and untouched.

## 2. Authentication review (frontend and backend together)

No new defect was found. Each requirement maps to evidence that already exists and was re-run:

| Question | Evidence |
|---|---|
| Viewers cannot perform analyst/admin writes | `test_full_rbac_inventory` probes every operation as all three roles; `test_workflow_rbac_matrix` shows the viewer refused on every write |
| Analysts cannot use admin functions | same inventory; admin routes are `require_role(admin)` in the backend; real-browser run: analyst refused at `/admin` |
| Roles enforced by the backend, not the UI | role is re-read from the database on every request; `test_route_security` rejects anonymous calls to every route |
| Route guards are not security controls | guards only shape navigation; the inventory test calls the API directly |
| Wrong-portal login leaves no session | real-backend Playwright test: login, immediate logout and revocation, no `soc_refresh` cookie, `/dashboard` still needs sign-in; the page reports revocation only when the server confirmed it |
| Logout and expiry are consistent | real-backend tests for logout, Back button, expiry and push-driven sign-out of a deactivated admin |
| Refresh-token reuse | `test_refresh_tokens`: reuse revokes the whole family; concurrent refresh answered 409 and retried |
| Inactive or demoted users cannot keep refreshing | tests for deactivation, reactivation, role change, password change, CLI recovery; `tokens_valid_from` revokes access tokens |
| No sensitive data in errors or logs | login errors are generic; **new in Day 36:** a real-backend browser test asserts no password (real or wrong) and no refresh-cookie value in any API response or console message; the live run also scanned the backend log |

## 3. Code change

One test only: `frontend/e2e/auth.real.spec.ts` gained `[real backend] sensitive data` (23 real-backend tests now).
No production code changed.

## 4. Accessibility: what was and was not tested

| Check | Result |
|---|---|
| Chromium accessibility tree (`ariaSnapshot`) of initial, empty-submit, refused sign-in, wrong-portal and signed-out states | Passed: one `h1`; `alert`/`status` precede the fields; focus lands on the password after a refused sign-in and on the username after an empty submit; `aria-describedby` present. **This is a tree review, not a screen-reader test.** |
| Tab order | Passed: skip link, username, password, show-password, submit, other entrance, then focus leaves the page; no trap; every stop shows a 2 px outline |
| Zoom | Passed in emulation only (device scale 2/3/4 in a 1280×720 window = 640, 427 and 320 CSS px): no horizontal overflow. Not real Ctrl-+ zoom |
| Forced colours, reduced motion | Emulated, covered by automated tests (Day 34) |
| **VoiceOver** | **Not performed.** It exists on this Mac but has never been configured; driving it needs a system-wide screen reader, system dialogs and scripting, and speech output cannot be heard in this environment. Pending |
| **NVDA, Windows High Contrast** | **Not tested** (no Windows environment). Pending |
| Password managers, real browser zoom, Firefox, WebKit | Not tested. Pending |

## 5. Live site inspection

The real FastAPI app ran with the throwaway MongoDB and seeded disposable viewer, analyst and admin accounts with
random passwords, behind Vite dev (5176) and a `vite preview` production build (5177). The scripted browser
walkthrough passed **39/39 on the production build** (38/39 on dev; the one miss was a wrong expectation in my
script about where an admin sign-out lands, which is `/login/admin` by design, and was corrected):

- landing pages and role-filtered navigation; `/admin`, `/audit`, `/sources` refused for the viewer, `/admin` refused for the analyst
- empty submit, generic error on a bad password, wrong portal, admin signing in at `/login` landing on `/admin`
- reload restores the session; sign-out notice; Back does not reveal protected pages; anonymous redirect; standalone 404
- no horizontal overflow at 320/390/768 and zoom equivalents
- console and network: only expected 401s (anonymous refresh probe, bad login) and `ERR_ABORTED` from closing contexts
- backend log: no stack traces and no credentials
- Visual review at 1440, 320 and 400 % zoom: consistent with the Editorial Intelligence design; no in-scope defects.
  A cosmetic empty strip under "Alerts by severity" on the viewer dashboard is outside Stage 1 and was left.
- Dev-only `409` on `/auth/refresh`: React StrictMode double-mount. Absent in the production build. Documented as limitation 24, not changed.

## 6. Regression results

| Suite | Result |
|---|---|
| Backend pytest (full, with coverage), Mongo on the throwaway instance | 1959 passed, 96% coverage, 21m37s |
| Backend ruff, ruff format, mypy | clean (261 files formatted, 260 files type-checked) |
| Frontend Vitest | 834 passed (53 files) |
| ESLint, Prettier, `tsc -b`, `tsc -p tsconfig.e2e.json` | clean |
| Production build | OK |
| `npm audit --audit-level=high` | 0 vulnerabilities |
| Playwright mocked | 46 passed |
| Playwright real backend | 23 passed (22 earlier plus the new test; the new test also passed 3/3 repeated) |
| Collector contract tests | 57 passed |
| Collector unit and process tests | 1229 passed |
| Collector ruff, ruff format, mypy | clean |
| `docker compose config` (throwaway env values) | OK |
| gitleaks on `origin/main` history | no leaks |
| Docker image builds | not run locally; run by CI |

Gitleaks over all local refs reported 2 hits, both in the user's local tag `backup/day12-pre-rewrite` (commit
`0201404`): the fixture `DB_PASSWORD=topsecret` in `collector/tests/unit/test_redact.py` and a `model_dump` line in
a contract test. Both are false positives (test fixtures). The tag was left untouched; it is not on `origin/main`.

## 7. CI, PR and merge

See the final report in the PR description for the PR number, GitHub Actions run ID and merge commit.
