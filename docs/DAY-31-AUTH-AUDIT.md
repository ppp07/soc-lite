# Day 31 — Authentication, Authorization & Login Architecture Audit

> **Intended final location:** `docs/phase-7/DAY-31-AUTH-AUDIT.md`. That directory does not exist and was deliberately not created on Day 31 (audit-only day), so this file sits in `docs/` next to the other Day reports. Move it when Phase 7 documentation is set up.

| | |
|---|---|
| Repository | `/Users/mac/Projects/soc-lite` |
| Branch at start | `chore/day-30-final-release` (working tree clean) |
| HEAD | `3f7eefa` (Day 29 merged via PR #52; Day 30 docs on top) |
| Scope | Inspection and planning only. No application code, config, tests or users were changed. This file is the only addition. |
| Method | Code reading of backend and frontend, plus two focused offline test runs (section 9). No Docker, no MongoDB, no credentials, no live requests. |

**Classification key:** ✅ Verified working · ❌ Verified issue · ⚠️ Potential risk · ❔ Not investigated · ➖ Not applicable.
"Verified" means confirmed by reading the code and, where stated, by a test that was actually run on Day 31. A test that exists but was not run today is called out as such. This is a design audit, not a penetration test.

---

## 1. Executive summary

- SOC-Lite already has a mature, well-tested authentication core: Argon2id passwords, a 15-minute HS256 access token held in browser memory, and a rotating opaque refresh token in an `HttpOnly`, `SameSite=Strict` cookie scoped to `/api/v1/auth`, with reuse detection, CSRF guard, per-IP throttle, account lockout and audit. **The new login experience needs no backend change.**
- There are **three** roles, not two: `viewer` < `analyst` < `admin` (hierarchical). Every non-public API operation declares a minimum role via `require_role`, and the user's role and active flag are re-read from MongoDB on every request. The JWT `role` claim is advisory.
- **There is no "analyst dashboard" and "admin dashboard".** There is one SPA with one `/dashboard`. Admins get extra pages (`/admin`, `/audit`), analysts and admins get `/sources`, and the sidebar hides what a role cannot use. "Appropriate experience after login" therefore needs a product decision (section 11).
- **The single structural obstacle** to a standalone login: `/login` is a child of `AppShell`, so signed-out visitors see the full sidebar (with working links to every non-admin page), the top bar and a "Sample data" label around the sign-in card. An existing test pins that behaviour and must be rewritten on Day 32.
- **No confirmed privilege-escalation, missing-authorization or client-only-restriction vulnerability was found.** What was found: copy that misdescribes session behaviour, a login layout that leaks navigation to anonymous users, a misleading root `DESIGN.md`, and several potential risks that matter specifically for a **public** deployment (per-IP login limiter behind CDNs/NAT, lockout of the only admin, no MFA or password recovery, no HSTS in the repo's nginx config).
- The design system (tokens, Fraunces/Inter/JetBrains Mono, `Field`/`Button`/`Card`, `fade-in` keyframe, global reduced-motion rule) can carry two distinct login variants **without new dependencies**. No animation library is installed.

---

## 2. Existing authentication architecture

| Aspect | Implementation | Status |
|---|---|---|
| Mechanism | Short-lived **JWT access token** (Bearer header) + **opaque rotating refresh token** (cookie). `backend/app/core/security.py`, `modules/auth/*`; ADR-0004, ADR-0011 | ✅ |
| Login endpoint | `POST /api/v1/auth/login`, body `{username, password}`, `extra="forbid"`, username 1–64, password 1–128 (`auth/schemas.py`) | ✅ |
| Refresh endpoint | `POST /api/v1/auth/refresh`: cookie + CSRF guard + refresh rate limit | ✅ |
| Logout endpoint | `POST /api/v1/auth/logout` (204, idempotent): revokes the token's whole family, clears the cookie, ends the user's SSE streams | ✅ |
| Identity endpoint | `GET /api/v1/auth/me` (any role) | ✅ |
| Access token | HS256 pinned on decode; required claims `sub, role, exp, iat, jti, iss, aud`; default TTL 15 min (`SOC_ACCESS_TOKEN_TTL_MINUTES`, 1–60) | ✅ code + unit tests run today |
| Refresh token | 256-bit `secrets.token_urlsafe(32)`, only SHA-256 stored; idle expiry 8 h, absolute 30 days (fixed per family); reuse outside a 10 s grace revokes the family | ✅ code |
| Cookie | `soc_refresh`, `HttpOnly`, `SameSite=Strict`, path `/api/v1/auth`, `Secure` forced when `environment=production`, otherwise `SOC_REFRESH_COOKIE_SECURE`; `Cache-Control: no-store` | ✅ code |
| Browser token storage | Access token in module memory only (`frontend/src/api/session.ts`). A grep of `frontend/src` found no `localStorage`/`sessionStorage` use (only a comment) and no `console.*` calls in non-test code | ✅ |
| Session restore | On load `AuthProvider` calls refresh; shows a loading state, never a flash of the login page; a failed *attempt* (offline) is distinguished from "no session" | ✅ (frontend auth tests run today) |
| Renewal | Scheduled at 80 % of access-token life (min 5 s); bounded retries (10/20/40/80/160 s) on transient errors; definite refusal signs out | ✅ (tests run today) |
| Password hashing | Argon2id via `pwdlib`; hash and verify run in a thread (off the event loop); unknown/inactive/locked users verify against a dummy hash (timing parity) | ✅ code + unit tests run today |
| Password policy | 12–128 chars, small deny-list, ≥4 distinct characters, must not contain the username. Enforced when an admin creates or updates a user | ✅ code |
| Identity model | `UserRecord` (id, email, username, `password_hash`, `role`, `is_active`, `failed_login_count`, `locked_until`, `tokens_valid_from`, timestamps); the client only ever receives `UserPublic` | ✅ |
| Role storage | `role` field on the user document; enum `Role` with `satisfies()` hierarchy | ✅ |
| Revocation | Password change, deactivation and reactivation set `tokens_valid_from` (rejects older access tokens, fail-closed at 1 s resolution) and revoke refresh families | ✅ code (integration tests exist; not run today) |
| Rate limiting | `RateLimiter` sliding window, **per client IP, in memory**: login 10/min, refresh+logout 30/min. No per-username throttle | ⚠️ see R1 |
| Lockout | 5 consecutive failures → locked 15 min; same generic 401; audited `auth.lockout`; no unlock endpoint | ⚠️ see R2 |
| Account activation | `is_active` flag; inactive users get the generic 401. No self-activation | ✅ |
| Registration | **None.** Users are created by an admin (`POST /users`) or by the `create-admin` CLI. A test asserts no public registration route | ✅ |
| Password recovery / self-service change | **None.** Passwords are changed only by an admin (`PATCH /users/{id}`) | ❔ gap, see R3 |
| MFA | None | ⚠️ R3 |
| Error handling | Login failure is one message, `Incorrect username or password.`, for unknown user, bad password, locked and inactive. 429 returns `Retry-After` | ✅ |
| Client IP | `X-Forwarded-For` honoured only from `SOC_TRUSTED_PROXIES`, **last entry only** (single trusted hop assumed) | ✅ for the Compose topology; ⚠️ R1 for others |

---

## 3. Authentication request flow (login)

1. `LoginForm.submit` → `useAuth().signIn(username.trim(), password)` (`features/auth/LoginForm.tsx`, `AuthProvider.tsx`).
2. `api/auth.login` → `request('/auth/login', {method:'POST', auth:false})`: no bearer, JSON body, `credentials: 'same-origin'`, 10 s timeout; response validated by a zod schema (`api/http.ts`).
3. nginx (`frontend/nginx/default.conf`) proxies `/api/` to `backend:8000`, replaces `Cache-Control` with `no-store`, adds CSP and security headers. `/login` itself is served by the SPA fallback (`try_files $uri /index.html`, `no-cache`).
4. FastAPI middleware: CORS (explicit origin allow-list, credentials allowed) → request context → publish-on-write → body-size limit (64 KiB).
5. Route dependency `enforce_login_rate_limit`: per-IP check **before** any DB or hashing work → `429` + `Retry-After`.
6. `AuthService.login`: find user (username normalised lower-case) → compute `locked`/`usable` → `verify_password_async` (dummy hash if unusable).
   - **Failure:** if a real, active, unlocked account: `register_failed_login` (may lock + audit `auth.lockout`); audit `auth.login_failure` with reason (`unknown_user|bad_password|locked|denied`) and the username truncated to 64 chars; respond `401` with the generic message.
   - **Success:** `register_successful_login` (resets counter, sets `last_login_at`), mint access token with the **database** role, audit `auth.login_success`, start a refresh family (stores hash, IP, user agent ≤200 chars).
7. Router sets the refresh cookie and returns `TokenResponse {access_token, token_type, expires_in, user: UserPublic}`.
8. `AuthProvider.apply`: token to memory, `user` to state, schedule renewal. `LoginPage` sees `user` and `<Navigate>`s to `safeReturnPath(location.state.from, '/dashboard')`.
9. Every later call: `Authorization: Bearer`; on 401 the client refreshes once (single-flight) and replays; a second 401 ends the session (`notifyUnauthorized`), clears the query cache and `RequireAuth` redirects to `/login` with the wanted path in router state.
10. Per request on the server: `get_current_user` decodes the token, **reloads the user from MongoDB**, rejects inactive users and tokens issued at or before `tokens_valid_from`; `require_role(min)` compares `user.role` (from the DB) and audits denials as `authz.denied`.
11. Logout: `signOut` fires `POST /auth/logout` (CSRF header + allow-listed `Origin`), then clears local state regardless of the result.

---

## 4. Existing roles and permissions

Roles (`Role` enum, hierarchical): **viewer (1) < analyst (2) < admin (3)**. A role satisfies a route if its rank ≥ the minimum. Source of truth for the table below: `EXPECTED` in `backend/tests/integration/test_full_rbac_inventory.py`, cross-checked against the routers. That test asserts the OpenAPI document and the matrix are identical and probes every operation with all three roles; **it requires MongoDB and was not run on Day 31.**

| Role | Can do (API) | Cannot do |
|---|---|---|
| **viewer** | Read dashboard, events, alerts (+history), incidents (+timeline), rules, ML status, response playbooks/executions/action list; open the live stream; `/auth/me` | Any write; sources; user directory; audit |
| **analyst** (viewer +) | Acknowledge/status/reopen/note/assign alerts; create/edit/link/note/status/assign incidents; ML feedback; run/cancel response executions and create executions for an incident; read sources; list assignable users | Users, API keys, audit, rules edit, source writes and keys, detection/ML/correlation runs, playbook create/edit, approve/reject executions |
| **admin** (analyst +) | User create/list/get/update (role, active, password); API keys; audit log; edit rules; create/edit sources and issue/rotate keys; trigger detection, ML and correlation runs; create/edit playbooks; approve/reject executions | Demote or deactivate self; remove the last active admin (both enforced server-side) |

Ingestion (`POST /ingest/events`) is a separate machine path authenticated by per-source API key, not a user role.

Enforcement: server-side on every route through `require_role`; role and `is_active` re-read from the DB each request; denials audited. Frontend route protection also exists (section 5) but is explicitly cosmetic.

---

## 5. Frontend route inventory

Defined in `src/router.tsx` and `src/routes.ts` (single source of truth for nav + routes).

| Route | Guard | Notes |
|---|---|---|
| `/login` | public | **Child of `AppShell`** (sidebar + topbar render). Signed-in visitors are redirected on to `from` or `/dashboard` |
| `/` | `RequireAuth` | redirects to `/dashboard` |
| `/dashboard`, `/alerts`, `/incidents`, `/events`, `/rules`, `/response`, `/ml` | `RequireAuth` (any role) | |
| `/alerts/:id`, `/incidents/:id`, `/response/executions/:id`, `/response/playbooks/:id` | `RequireAuth` | detail pages |
| `/sources` | `RequireAuth` + `RequireAnalyst` | viewers see an inline "Analysts and administrators only" |
| `/audit`, `/admin` | `RequireAuth` + `RequireAdmin` | non-admins see an inline "Administrators only" |
| `*` | public | `NotFoundPage`, **inside the shell** (anonymous users see the sidebar here too) |
| Registration, password recovery, `/logout`, `/unauthorized` | **do not exist** | sign-out is an action (top-bar button); 403 is rendered in place |

Behaviours (from code and the frontend tests run today):

- **Unauthenticated → protected route:** loading state while restore runs, then `<Navigate to="/login" replace state={{from}}>`. The target is never put in the URL. ✅ (`LoginRouting.test.tsx`)
- **After login:** `safeReturnPath` accepts only same-origin in-app paths (rejects `//x`, `/\x`, absolute URLs, control characters, `/login*`). Fallback is `/dashboard` for every role. ✅ (`returnTo.test.ts`)
- **Analyst → `/admin` or `/audit`:** URL stays, in-shell 403 view. The API would also return 403. ✅ by code; no dedicated test of the analyst case was found (`AdminPage.test.tsx`/`AuditPage.test.tsx` exist and reference the guard; ❔ whether they cover the analyst role).
- **Admin → analyst pages:** allowed (hierarchy). There is no admin-excluded page.
- **Sidebar:** part of the shared `AppShell`; entries are filtered by `isAdmin`/`canWrite` and are not signed-in-aware. So `/login` and `*` show all public-role nav items to anonymous visitors. ❌ (I1)
- **Can login use an independent layout?** Yes. The `/login` route and the shell's `pathname === LOGIN_PATH && 'flex flex-col'` special case are the only coupling. Moving login to a sibling top-level route with its own layout does not touch other pages.

---

## 6. Backend authorization architecture

- `require_role(minimum)` (`modules/auth/deps.py`) is the single declaration mechanism. Routers attach it per route, or at router level (`dashboard`, `events`, `rules`, `alerts`: viewer).
- `get_current_user` = bearer → `decode_access_token` → DB lookup → active check → `tokens_valid_from` check. The role used is `UserRecord.role` from the database; the claim is never consulted for authorization (a test, `test_role_in_token_is_not_trusted`, exists; not run today).
- Denials write an `authz.denied` audit record (actor, role, path, required role, IP, request id).
- Public operations are an explicit allow-list in tests: `/health`, `/ready`, `/api/v1/health`, `auth/login|refresh|logout`, `/stream` (its own auth tests), `/ingest/events` (API key). `/docs` and `/openapi.json` are disabled in production.
- Last-admin and self-demotion guards live in `UsersService.update_user` under an `asyncio.Lock` plus post-update verification (single-process; a concurrency test exists).
- Mass assignment: `UserCreate`/`UserUpdate`/`LoginRequest` use `extra="forbid"`; `role` is accepted only on admin-protected user endpoints. There is no path by which a login request can set a role. ✅

---

## 7. Existing login page and layout analysis

`features/auth/LoginPage.tsx` + `LoginForm.tsx`:

- Single centred `Card` (max-w-md) with `h1` "Sign in" (Fraunces via the global `h1` rule), username + password `Field`s (`autoComplete` set, `maxLength` 64/128, `required`), a `role="alert"` error paragraph, a `Button` with `loading` (spinner + `aria-busy`), and a footnote.
- Focus moves to the heading after being redirected (not on first load). Password is cleared after a failure.
- Error mapping: 401 → "Incorrect username or password."; 429 → generic "wait a minute" (the `Retry-After` header is not surfaced); else `describeError`.
- Rendered inside `AppShell`; `<main>` gets `flex flex-col` for centring.

Findings:

- ❌ **I1 – Layout leak.** Anonymous visitors see the full sidebar (all non-admin routes, as links to pages that immediately redirect back), the top bar with disabled "Last 24 hours"/"Search" controls, and a "Sample data" badge around the sign-in form. Pinned by `LoginRouting.test.tsx › keeps the shell (sidebar, banner) around the login card`.
- ❌ **I2 – Inaccurate copy.** The footnote says *"Your session lasts until you reload or sign out. There is no 'remember me'."* In fact a reload **restores** the session from the refresh cookie (8 h idle, 30 days absolute). The description *"SOC-Lite is for signed-in analysts"* also ignores viewers and admins.
- ❌ **I3 – `NotFoundPage` inside the shell** shows the same anonymous sidebar. Minor.
- ❌ **I4 – Misleading `DESIGN.md`.** The root `DESIGN.md` documents a *Mastercard-inspired* system (pills, orbits, signal orange), which contradicts Editorial Intelligence. The real design source is `src/theme/tokens.css` + `base.css`. Day 32 must not follow `DESIGN.md`.
- ❌ **I5 – Return path after switching accounts (code reading, no test).** After sign-out, `RequireAuth` redirects to `/login` with `from` = the page just left. If a lower-privileged user signs in next in the same tab, they land on that page (possibly an in-shell 403). Harmless to security, poor UX; worth defining behaviour for the new login.
- ⚠️ No "session expired" message distinguishes an ended session from a first visit.

---

## 8. Design system and animation findings

- **Tokens:** `src/theme/tokens.css` — two layers: `--ref-*` palette (not exposed as utilities) and semantic `@theme static` tokens. Tailwind's default palette is removed, so every colour must be a token. Palette: sand (ivory → ink), muted teal (`accent`, 50–900 reference steps), restrained coral (`coral`, "editorial highlight, never severity"), severity and status families. Radii modest (≤ 1 rem), warm-brown shadows, spacing roles (`gutter`, `card`, `stack`, `section`). Contrast of every pairing is asserted in `tokens.contrast.test.ts`: **any new token (e.g. a dark admin panel) must be added there.**
- **Type:** Fraunces (`--font-display`, `type-display`, `type-numeral`), Inter (UI, 14 px base), JetBrains Mono (`type-data`). `type-overline` for small uppercase labels. All self-hosted via `@fontsource-variable` (CSP is `'self'` only, so no external fonts or scripts).
- **Components reusable for login:** `Field`/`TextInput`, `Button` (variants, `loading`, `leadingIcon`), `Card`, `Wordmark` (reticle SVG), `ErrorState`, `LoadingState`, `buttonStyles`.
- **Icons:** `lucide-react` (already used throughout).
- **Motion:** no Framer Motion / Motion / GSAP installed. Existing motion is limited to: `--animate-fade-in` (160 ms, `fade-in` keyframe), `animate-pulse` skeletons, `animate-spin` spinner, 120/200/320 ms durations, and a **global `prefers-reduced-motion` override** in `base.css`. Chart animation honours `usePrefersReducedMotion`.
- **Decorative effects:** none exist (no gradients, noise, grids). The only graphic mark is the `Wordmark` reticle.
- **Responsive:** `lg` (64 rem) is the shell breakpoint; `useMediaQuery` hook exists.
- **Constraint:** CSP forbids inline scripts and external resources; `style-src 'unsafe-inline'` is allowed. Pure CSS/SVG treatments fit; no remote images or fonts.
- **Verdict:** ✅ The system can support two related but distinct login variants with zero new dependencies.

### Visual direction (for Day 32–34; not implemented)

Principles: ivory paper, Fraunces headline, mono for technical facts, one teal accent, coral used once as a hairline or dot. No dark neon, no matrix rain, no threat maps, no fake statistics, no glow. Only facts the product can actually state (e.g. "Actions are audited").

**Shared:** full-viewport `bg-bg`, no sidebar/topbar/"Sample data", a skip link, a compact `Wordmark` at top-left, a footer line (product name, version if available, link between the two portals). Two-column split at `lg` (editorial panel + form card), single column below with the panel collapsing to a short header. Form: reuse `Field`/`TextInput`/`Button`; add a show/hide password toggle (lucide `Eye`/`EyeOff`, labelled, `aria-pressed`). Error text in `role="alert"` (coral-soft, text not colour alone). Entrance: the existing 160 ms `fade-in` only.

**Analyst login (default `/login`):** light. Editorial panel on `bg-surface-sunken` with a large Fraunces headline (e.g. "Triage with context." — copy to be agreed), a short two-line description, and a quiet mono caption such as `session · 15 min access token · 8 h idle`. Primary teal button "Sign in". Secondary link "Administrator sign-in →".

**Admin login (`/login/admin`):** same layout and components, differentiated by *surface and labelling*, not by a new design system: editorial panel in deep teal ink (new semantic token mapped to `--ref-teal-900`/`800` with `text-inverse`), overline `ADMINISTRATOR ACCESS` in mono, a single coral hairline rule, copy stating that administrative actions are recorded in the audit log, and a `ShieldCheck` mark. Button copy "Sign in as administrator" (same teal primary). Secondary link "Analyst sign-in →". It must never imply that the URL protects anything.

**Shared states:** idle · field validation (native `required` + inline hint) · submitting (button spinner, fields disabled, `aria-busy`) · bad credentials (generic message, password cleared, focus to password) · rate limited (use `Retry-After` if surfaced; else the existing wording) · network/server error (`describeError`, distinct from bad credentials) · session-ended notice (from `RequireAuth` redirect, e.g. `state.reason`) · wrong-portal notice (section 12) · success ("Signed in. Redirecting…" in a polite live region, then navigate). Reduced motion is already handled globally.

---

## 9. Existing test coverage

**Run on Day 31 (offline, no Docker/Mongo, no users created):**

| Command | Result |
|---|---|
| `backend/.venv/bin/python -m pytest tests/unit/test_security.py tests/unit/test_ratelimit_roles_audit.py -q` | **24 passed** |
| `npx vitest run src/features/auth src/api/httpAuth.test.ts` (in `frontend/`) | **5 files, 68 tests passed** |

**Exist but were NOT run today (they need the throwaway MongoDB from `scripts/test-mongo.sh`):** the whole `backend/tests/integration` suite, including the ones below. Their results are therefore not re-verified here.

| Area | Existing tests |
|---|---|
| Login, lockout, generic failure, case-insensitivity, rate limit, oversize/unknown fields | `integration/test_auth_flow.py` |
| Token forgery/expiry/`alg:none`/audience/issuer | `unit/test_security.py` (run), `test_auth_flow.py` |
| Role claim not trusted; deactivation and password change invalidate tokens; reactivation does not resurrect | `test_auth_flow.py` |
| Refresh rotation, reuse detection, logout | `integration/test_refresh_tokens.py` |
| Whole-API role matrix (every operation × 3 roles) | `test_full_rbac_inventory.py`, `test_operator_rbac_matrix.py`, `test_workflow_rbac_matrix.py` |
| Anonymous rejected on every non-public operation | `test_route_security.py`, `test_auth_flow.py` |
| SSE auth and revocation | `test_stream_security.py` |
| CORS | `test_cors.py` |
| Last-admin / self-demotion / concurrency | `test_auth_flow.py` |
| Frontend: restore, renewal, bounded retry, sign-out, expired session, return-path, token memory, late-401 isolation | `AuthRestore`, `AuthRenewal`, `LoginRouting`, `returnTo`, `httpAuth` tests (run) |
| Frontend: shell landmarks, mobile drawer, admin-area nav labels | `layouts/AppShell.test.tsx`, `routes.test.tsx` |
| Page-level role guard | `AdminPage.test.tsx`, `AuditPage.test.tsx`, `SourcesPage.test.tsx` reference the guards (❔ exact cases not read) |

**Gaps:** no browser-level (Playwright) test of login/redirect/back-button; no test that anonymous `/login` shows no shell (the current test asserts the opposite); no test for a role-aware landing or a wrong-portal attempt; no test of the post-logout `from` behaviour with a different user; no a11y assertions on the login form.

---

## 10. Security findings and risks

### Verified working
- ✅ **S1** Server-side authorization on every route with DB-authoritative role and active state (code reading; matrix test exists, not run today).
- ✅ **S2** No path for a client to choose its role at login (`LoginRequest` is `extra=forbid`, role comes from the DB).
- ✅ **S3** No public registration; no password-reset surface to attack.
- ✅ **S4** Cookie flags, path scoping and CSRF triple-guard on refresh/logout (code).
- ✅ **S5** Generic login failure + dummy-hash timing parity (code + test exists).
- ✅ **S6** `safeReturnPath` blocks open redirects (unit tests run today).
- ✅ **S7** No web-storage use and no `console` logging in frontend source (grep).
- ✅ **S8** Audit never stores passwords/tokens (sanitiser unit tests run today; `test_login_audit_trail_has_no_secrets` exists).

### Verified issues (none are vulnerabilities)
- ❌ **I1** Anonymous sidebar/topbar on `/login` and `*` (section 7).
- ❌ **I2** Footnote misstates session behaviour.
- ❌ **I4** Root `DESIGN.md` describes the wrong design system.
- ❌ **I5** Post-logout `from` reused for the next user (UX).

### Potential risks (need design decisions or tests)
- ⚠️ **R1 – Login limiter in public deployment.** Per-IP, in memory, counts every attempt including successes (10/min). Behind NAT or an office egress, legitimate analysts share a bucket. `get_client_ip` trusts only the **last** XFF entry from a trusted peer; with a CDN or second proxy in front of nginx, that entry is the CDN, so *all* users share one bucket (and per-IP audit data is wrong). Resets on restart; not shared across workers.
- ⚠️ **R2 – Lockout as denial of service.** Anyone who knows a username can lock it for 15 minutes; there is no unlock endpoint. A dedicated, discoverable admin login page makes the admin username a more obvious target. If the only admin is locked, there is no in-app recovery (CLI `create-admin --force` exists; not verified for this case).
- ⚠️ **R3 – No MFA, no self-service password change or recovery.** Acceptable for the current single-operator model; a gap for a public SaaS.
- ⚠️ **R4 – TLS/HSTS.** The repo's nginx serves plain HTTP on 8080 and sends no `Strict-Transport-Security`. TLS termination is outside the repo. In production the cookie is always `Secure`, so sign-in over plain HTTP will not persist (documented). ❔ deployment layer not inspected.
- ⚠️ **R5 – Client-only portal check.** If "Admin login" is implemented as a frontend check on the returned role, it is a UX filter only. That is acceptable **only** if the session for a non-admin is not left active in the admin flow and nothing treats the portal as authorization.
- ⚠️ **R6 – Fire-and-forget logout.** If the logout request fails (offline, CSRF/origin mismatch), local state is cleared but the refresh family stays valid until it expires (documented best effort).
- ⚠️ **R7 – Login has no Origin/CSRF check.** Standard for a JSON login behind CORS with no cookie dependence; login-CSRF (attacker signs victim into attacker's account) is low impact here. Noted, not a recommendation to change.
- ⚠️ **R8 – Multi-tenant readiness.** There is no `tenant_id` anywhere. Within one tenant, any analyst can edit any incident/alert by design (not an IDOR today). A SaaS move needs tenant scoping in the data model and `require_role` equivalents; out of scope for the login work.
- ❔ **R9 – Per-control UI gating** (e.g. whether Approve/Reject buttons are hidden for analysts) was not inspected; the API enforces regardless.
- ❔ **Not investigated:** deployment secrets handling (`.env` was deliberately not read), MongoDB hardening, GeoIP, collectors, the APORIA integration, dependency CVEs, and live behaviour of any endpoint.

**Confirmed vulnerabilities: none found. Privilege escalation, IDOR, unprotected routes and client-only restrictions: none identified by inspection, with the caveat that the integration matrix was not executed today.**

---

## 11. Recommended Analyst login architecture

1. **Route:** keep `/login` as the analyst (default) entry so existing bookmarks, `RequireAuth` redirects and `returnTo`/`LOGIN_PATH` keep working.
2. **Layout:** add an `AuthLayout` (no sidebar, topbar or sample-data badge; skip link and `<main id="main">` retained) and mount login as a **sibling top-level route** of the `AppShell` route in `router.tsx`, with its own `errorElement`. Remove the `pathname === LOGIN_PATH` branch from `AppShell`. Decide separately whether `NotFoundPage` should use `AuthLayout` when signed out.
3. **Components:** split `LoginForm` into a presentational `AuthCard`/form (props: heading, description, submit label, variant) plus shared logic: `useAuth().signIn`, `loginMessage`, `safeReturnPath`. Same `signIn` → same `/auth/login` → same cookie, expiry, lockout, rate limit and audit.
4. **After login:** use `from` if it passes `safeReturnPath`; else `/dashboard` for viewer/analyst. Admins who sign in here also go to `/dashboard` (admin ⊇ analyst) unless a decision below says otherwise.
5. **Viewers:** use the analyst login (read-only access is already enforced by API and UI).
6. **Copy:** fix I2. State real session behaviour or omit it.
7. **Backend:** no change.

## 12. Recommended Admin login architecture

1. **Route:** `/login/admin`. Rationale: `safeReturnPath` already rejects `/login` and anything under `/login/`, so the new path can never become a post-login redirect target and `/admin` (the protected admin area) stays unambiguous. Alternative `/admin/login` is more conventional but needs `safeReturnPath` and the guard tree adjusted.
2. **Same auth path.** The page calls the same `signIn`. It adds no endpoint, no body field and no header. **A hidden or separate URL is not a security boundary.**
3. **Authorization stays server-side.** After sign-in, the UI reads the role the **server** returned (not the JWT, not local state). Admin pages are still protected by `RequireAdmin` in the UI and by `require_role(ADMIN)` on every `/users`, `/api-keys`, `/audit` etc. call; those would return 403 to an analyst whatever URL they visit.
4. **Wrong-portal behaviour (decision needed).** Recommended: if the signed-in role is not `admin`, **immediately call `signOut()`** (revokes the refresh family server-side) and show "This account does not have administrator access. Use the analyst sign-in." This keeps the admin entry honest and never leaves a non-admin session created through the admin door. Alternative: keep the session and send them to `/dashboard`. Either way the API is the boundary. `signIn` must be changed to **return the `SessionUser`** (today it returns `void`) so the form can decide without reading mutable context.
5. **After success (admin):** `from` if safe, else `/admin` (Administration) or `/dashboard` (decision needed; see section 16).
6. **Admin using analyst login:** allowed; they land on `/dashboard` with the admin nav items visible.
7. **Defence in depth to keep:** audit of every login, lockout, per-IP limiter, Argon2id, short access token, `tokens_valid_from`.
8. **Optional later (not Day 32):** an audit detail recording which entry point was used. It would have to be an **untrusted label**, never used for authorization, and needs a backend schema change, so it is out of scope unless requested.

---

## 13. Files and components likely to change in Days 32–34

Suggested split: **Day 32** foundation + analyst login; **Day 33** admin login; **Day 34** polish, responsive, a11y, visual QA. (The roadmap for 32–34 was not defined in the prompt; adjust if it was.)

| File | Change | Day |
|---|---|---|
| `frontend/src/layouts/AuthLayout.tsx` (new) | Standalone layout: skip link, `<main>`, wordmark, footer | 32 |
| `frontend/src/router.tsx` | Mount `/login` (and later `/login/admin`) outside `AppShell`; keep `errorElement` | 32/33 |
| `frontend/src/layouts/AppShell.tsx` | Remove `LOGIN_PATH` special case | 32 |
| `frontend/src/features/auth/LoginPage.tsx`, `LoginForm.tsx` | Refactor into shared form + analyst variant; show/hide password; states; copy fix | 32 |
| `frontend/src/features/auth/AdminLoginPage.tsx` (new) | Admin variant and wrong-portal handling | 33 |
| `frontend/src/features/auth/AuthProvider.tsx`, `AuthContext.ts` | `signIn` returns `SessionUser` | 33 (small; can land on 32) |
| `frontend/src/features/auth/returnTo.ts` | Likely none (`/login/*` already rejected); add test cases for `/login/admin` | 33 |
| `frontend/src/theme/tokens.css`, `tokens.contrast.test.ts` | New semantic token(s) for the admin panel + contrast assertions | 33 |
| `frontend/src/routes.ts` | Possibly constants for the two login paths | 32 |
| `frontend/src/pages/NotFoundPage.tsx` / router | Optional: signed-out 404 without the shell | 34 |
| `frontend/src/layouts/Topbar.tsx` | Sign-in link target if needed | 32 |
| `frontend/src/features/auth/LoginRouting.test.tsx` | **Rewrite** the "keeps the shell" test | 32 |
| Docs: `docs/frontend.md`, `docs/security.md`, `docs/KNOWN-LIMITATIONS.md` | Describe the two entry points and that they are UX only | 34 |
| Backend | **None expected** | — |
| Dependencies | **None** | — |

## 14. Tests to add in Days 35–36

**Frontend (vitest + MSW):**
1. `/login` and `/login/admin` render **no** `navigation "Primary"`, no top bar and no "Sample data" for anonymous visitors.
2. Protected route → `/login` with `from`; success returns to `from`; unsafe `from` ignored; `/login/admin` is not a valid return target.
3. Analyst credentials on the admin page → server returns role `analyst` → signed out (logout request observed), message shown, no admin nav ever rendered, access token empty.
4. Admin on admin page → lands on the chosen admin destination; admin on analyst page works.
5. Viewer login → read-only nav; `/sources`, `/admin`, `/audit` show the in-place 403.
6. Analyst visiting `/admin` and `/audit` directly → 403 view and no admin API call is made.
7. States: submitting disables fields; 401 generic + password cleared + focus; 429; network error distinct; session-ended notice; success live region.
8. A11y: labelled fields, `role="alert"`, focus order, show/hide toggle `aria-pressed`, reduced motion, 320 px and 1280 px layouts.
9. Post-logout then different user: defined landing behaviour (I5).
10. Token never in storage, URL or console after login (extend the existing memory-only test).

**Backend (pytest, MongoDB):**
11. Regression guard: `LoginRequest` still rejects extra fields such as `role`/`portal`.
12. An analyst token and an *analyst-minted token with a forged `role: admin`* both get 403 on `/users`, `/api-keys`, `/audit` (extend `test_role_in_token_is_not_trusted` to a real admin route).
13. Re-run the full RBAC inventory as a gate before release.
14. (If R1 is addressed) limiter tests with a two-hop `X-Forwarded-For` and `trusted_proxies`.

**End-to-end (Playwright, local stack):** login → logout → back button shows no protected data; analyst typing `/admin` URL; admin portal with analyst credentials; session expiry mid-use; keyboard-only login. Playwright CLI is available as a skill; no browser E2E suite exists today.

## 15. Day 32 implementation plan

1. Branch from the agreed base (propose `feat/day-32-analyst-login`; **do not** build on `chore/day-30-final-release` without confirmation).
2. Confirm decisions in section 16 (route, landing, wrong-portal behaviour).
3. Write the failing tests first: anonymous `/login` has no shell; keep the existing return-path and restore tests green.
4. Add `AuthLayout`; move `/login` to a sibling top-level route; delete the `AppShell` special case.
5. Extract the shared form and build the analyst variant using existing tokens and components (no new dependency). Fix the copy. Add show/hide password.
6. Make `signIn` return the `SessionUser` (prepares Day 33; tiny, covered by existing tests).
7. Rewrite `LoginRouting.test.tsx › keeps the shell…`; run `vitest`, `eslint`, `tsc -b`, `build`, `prettier --check`.
8. Manual check in the real stack: login, wrong password, lockout message, reload restore, logout, back button. Capture screenshots for evidence.
9. Report batch results (owner approves each major batch). Do not touch backend, nginx, Docker or `.env`.

## 16. Known limitations and unresolved questions

**Limitations of this audit**
- Backend integration tests were **not** executed (they need the throwaway MongoDB). All integration-level claims rest on code reading plus the existence of those tests.
- No live requests, no browser run, no deployment-layer inspection (TLS, CDN, secrets), no per-button UI role review, no dependency audit.
- The `DESIGN.md` mismatch was identified by reading its header only.

**Decisions needed from the owner**
1. Admin route: `/login/admin` (recommended) or `/admin/login`?
2. Landing after login: admin → `/admin` or `/dashboard`? Do analysts get any different landing?
3. Wrong portal: sign the user out and explain (recommended), or keep the session and redirect?
4. Should viewers be told to use the analyst login, and should the analyst page mention viewers at all?
5. Should signed-out 404s also drop the shell?
6. Is a "session expired" notice wanted on the login page?
7. Is the deployment single-hop behind nginx (current `trusted_proxies` assumption), or will a CDN/load balancer sit in front (R1)?
8. Should `DESIGN.md` be replaced or removed to avoid misleading future work?
9. For the SaaS direction: MFA, password change/recovery and tenant scoping (R3, R8) need their own phases; none are prerequisites for Day 32.
