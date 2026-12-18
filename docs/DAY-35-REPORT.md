# Day 35 report

Branch `feat/day-32-standalone-login`. Starting HEAD `fe783b4`. **Nothing in this report is committed or pushed.** The original review, [DAY-35-AUTH-SECURITY-REVIEW.md](DAY-35-AUTH-SECURITY-REVIEW.md), is unchanged; corrections to it are in section 3.

## 1. GitHub Actions run `50112300339`

Manual dispatch (`workflow_dispatch`) of `ci.yml` on `feat/day-32-standalone-login` at `fe783b4`. **Conclusion: success, all seven jobs.**

| Job | Result | Notes |
|---|---|---|
| Browser tests (Playwright, mocked API) | success | 46 passed, Chromium 1259 from the official installer |
| Browser tests (Playwright, real backend) | success | 21 passed on the job's own `mongo:8` service |
| Frontend, Collector, Docker, Secret scan | success | |
| Backend (lint, types, tests) | success | see below |

**Backend pytest, diagnosed from the logs.** Not a failure and not a timeout: **1906 passed in 28 min 19 s** (the Pytest step took 1706 s). The time is the existing synthetic ML and detection-benchmark tests (the slowest eight each take 45–109 s). **Existing capacity problem, not a regression:** the whole job took 1798 s against `timeout-minutes: 30` (1800 s). Earlier runs of the same job took 1168 s to 1793 s, so it has been brushing the limit for a while; a slightly slower runner will fail it with a timeout that says nothing about correctness. Not changed in this task (outside the authorization); see section 8.

## 2. Security findings verified

All eight review items and the new findings were re-checked against the code at their cited locations. The review's findings and priorities **stand**; no finding was removed or re-rated.

## 3. Cross-check of the review (corrections, with evidence)

- **Label clash.** The summary table row for item 8 says "three small gaps (N1–N3 below)"; the detail section names them *N-audit-a/b/c*, while the headings N1–N3 are different findings (IPv6 keying, no global throttle, audit flooding). Read "N-audit-a/b/c".
- **Numbering differs from Day 31.** The review follows the Day 35 instruction's list. Mapping to Day 31: its R1 = items 1 and N1/N2, R2 = items 2 and 3, R3 = item 4, R4 = item 5, R5 = item 6.
- **Detail missed:** Day 31 R1 notes that the login limiter counts successful logins too (every attempt consumes the budget). That makes the shared-bucket problem in item 1 worse for shared addresses; it does not change the priority.
- **Checked and confirmed:** the stream is authorized through `require_role` (so a still-valid access token can reconnect after logout, item 7); reactivation does not clear a lock (`modules/users/service.py:110-133`); `user_state` revocation is audited only as `auth.refresh.failure` (`modules/auth/service.py`); the logout audit row has no `actor_role`.
- **Proposed tests vs the existing architecture:** the unit-level proposals fit `tests/unit` (pure functions and fake `Request`s, as in `test_client_ip.py`); the lockout, audit and revocation tests need the real-MongoDB `db_client`/`seed` fixtures in `tests/integration`. Both were used today.
- **Priorities:** agreed. One nuance recorded rather than changed: N1 (IPv6) is Medium because lockout still bounds guessing per account, but it fully defeats the per-IP *availability* protection, so it is worth doing early (done today).

## 4. Approved changes implemented

**A. Trusted-proxy documentation.** New section "Client address, trusted proxies and rate limiting" in `docs/security.md`: what depends on the address, how it is chosen, why the last forwarded entry and never client-supplied headers, how a TLS terminator or CDN changes the boundary (one shared bucket, shared `429`s, useless audit addresses), the nginx `set_real_ip_from` / `real_ip_header` fix with placeholders and no provider assumed, a six-point requirements and verification checklist, and the IPv6 rule. Cross-links in the `security.md` limitations table and `docs/configuration.md`.

**B. IPv6-aware rate limiting.**
- *Inspection:* the trusted-proxy boundary already exists and validates (`get_client_ip`: peer unless trusted; last `X-Forwarded-For` entry only; invalid falls back to the peer). The login, refresh and failed-API-key limiters were keyed by that string, so each IPv6 address was its own bucket.
- *Change:* `rate_limit_key()` in `backend/app/common/ratelimit.py` (standard `ipaddress` parsing): IPv4 unchanged; IPv4-mapped IPv6 folds to the IPv4 bucket; other IPv6 to its `/64` (zone id dropped); anything unparseable shares one fixed key (fails closed, so free-form text can never create keys). `get_rate_limit_key(request)` wraps `get_client_ip`, so no new header is trusted. Applied to `enforce_login_rate_limit`, `enforce_refresh_rate_limit` and the failed-API-key limiter. **Audit records keep the full address.** The `/64` is a constant, not a setting. Ingest limiting (per API key) is unaffected.
- *Not changed, stated plainly:* behind an untrusted shared proxy all clients still share one bucket (a deployment fix, section 4A); hosts sharing a `/64` share a budget; NAT64/6to4 embedded IPv4 is not unwrapped.
- *Tests:* `tests/unit/test_rate_limit_key.py`, 33 tests: IPv4 identity, `/64` membership and exact boundary (last address of one `/64`, first of the next), case and long-form spellings, `::` and `::1`, zone id, both spellings of mapped IPv4, 12 malformed or missing inputs (empty, text, truncated, out of range, leading zero, CIDR, whitespace, a list, 5000 characters), bounded keys, rotating addresses cannot escape the limit, neighbours unaffected, a forged header cannot pick the bucket, a trusted proxy's last entry is grouped, and the real login and refresh dependency functions throttle per `/64`. **Mutation check:** changing the prefix to 128 made 14 of them fail; restored afterwards.

**C. Access token after logout, pinned.** `test_an_issued_access_token_outlives_logout_until_its_own_expiry` (`tests/integration/test_refresh_tokens.py`): the logout revokes the family (no live token remains, `refresh` returns 401); the access token issued before it still passes `/auth/me`; its lifetime equals the configured 15 minutes (`exp - iat`, and `expires_in`); the remaining validity is positive and at most 15 minutes. The docstring states that this is a known limitation and tells whoever strengthens it to update the notes. No change to `tokens_valid_from`, no new revocation.

## 5. Login-CSRF investigation (D)

**Result: `POST /auth/login` is not vulnerable to login CSRF today, but the protection is implicit.**

*Code:* the body is a Pydantic JSON model (`extra="forbid"`); CORS allows only the configured origin list; login has **no** `Origin`/`Referer` check (refresh and logout do, via `require_csrf_protection`).

*Experiment* (disposable MongoDB, the real app through the Vite proxy, a Chromium page on `127.0.0.1:5999` attacking `localhost:5174`, a genuinely cross-site pair; credentials of a disposable account read in-process, never printed; scripts kept outside the repo; cleanup verified):

| Attempt | Result |
|---|---|
| `application/json` (control, same-origin style) | 200 |
| `text/plain` (with and without charset), no Content-Type, urlencoded fields, urlencoded JSON text, multipart | **422** each |
| Browser: HTML form `enctype=text/plain` crafted as JSON | 422, no cookie stored, victim's app stays signed out |
| Browser: urlencoded form | 422, no cookie, victim signed out |
| Browser: `fetch` `no-cors` `text/plain` with credentials | 422, no cookie, victim signed out |
| Browser: `fetch` `application/json` cross-origin | blocked at preflight, request never sent, no cookie |

*Does `SameSite=Strict` help?* **No**, and I verified it with a positive control: a stand-in server answering a cross-site form POST with `Set-Cookie: …; SameSite=Strict` **did** get its cookie stored in Chromium. SameSite limits *sending* cookies on cross-site requests, not *accepting* one from a cross-site response. If login ever accepted a form-encodable body, the cookie would be stored.

*What actually protects it:* (1) JSON-only parsing: every encoding a form or `no-cors` fetch can send is refused with 422; (2) the preflight for JSON from a foreign origin fails. Not claimed: that CORS alone makes it safe. Caveats: tested in Chromium only, through the Vite dev proxy (nginx not involved), against FastAPI 0.165; the behaviour depends on the framework's strict content-type handling, so a framework change or a custom content-type parser could silently reopen it.

*Also relevant to impact:* there is no public registration, so an attacker needs an account that an administrator created. The effect would be signing a victim into the attacker's account, which exposes the victim's actions to the attacker's view.

*Pinned by a test:* `test_a_cross_site_form_or_simple_request_cannot_log_a_victim_in` (`tests/integration/test_auth_flow.py`): the right credentials in every form-reachable encoding are refused, set no cookie and return no token; the foreign-origin preflight is a 400 without `Access-Control-Allow-Origin`.

*Proposed narrow fix, not implemented (pending your decision):* add the same Origin allow-list check that refresh and logout already use to login, rejecting a login whose `Origin` is present and not allow-listed. It is a few lines, uses existing code, and makes the property explicit instead of incidental. Cost: non-browser clients that send an unlisted `Origin` would be refused (none exist in the repo; the collector uses API keys).

## 6. Deferred, as instructed

Not implemented: lockout redesign or changes to thresholds and expiry; unlock UI or API; MFA; password recovery; HSTS or TLS; refresh-token architecture changes; global access-token revocation; large audit changes. Prepared instead: [DAY-35-LOCKOUT-DESIGN-PROPOSAL.md](DAY-35-LOCKOUT-DESIGN-PROPOSAL.md) (options A–F, abuse-resistance questions, no choice made) and [DAY-35-ADMIN-MFA-DESIGN-NOTE.md](DAY-35-ADMIN-MFA-DESIGN-NOTE.md). `docs/KNOWN-LIMITATIONS.md` gained entry 23.

## 7. Tests executed (this session, locally)

| Check | Result |
|---|---|
| `ruff check`, `ruff format --check`, `mypy` (260 files) | clean |
| New unit file `test_rate_limit_key.py` | 33 passed |
| Related unit files (`test_client_ip`, `test_ratelimit_roles_audit`, `test_security`, `test_config`) with the above | 95 passed |
| Integration (real throwaway MongoDB on `127.0.0.1:27018`): `test_auth_flow`, `test_refresh_tokens`, `test_route_security`, `test_full_rbac_inventory`, `test_api_keys_ingest`, `test_stream_security`, `test_cli` | **132 passed** |
| Playwright `real-backend` (login path with the new limiter) | **21 passed** |
| Login-CSRF experiment and positive control | run as tabulated in section 5 |

**Not run, and why:** the full backend suite (about 28 minutes; the unrelated ML and benchmark tests dominate and none of that code changed), the frontend checks and mocked Playwright (no frontend file changed). The previous full CI run (section 1) covered the Day 34 commits, **not** today's uncommitted changes, which have not been through CI.
Cleanup after the runs: 0 leftover `soclite_e2e_*` databases, no credentials file, nothing listening on the harness ports; the Compose stack and Docker volumes were not touched.

## 8. Remaining risks and open items

- Today's changes are local only; CI has not run on them.
- **Backend CI job is within 2 s of its 30-minute limit.** Suggested (needs your approval): raise `timeout-minutes` and/or mark the slow synthetic-data tests so they run in a separate job.
- Items 2, 3, 4, 5 and the reasons for deferral are as in the review. Item 1 still needs the deployment-side nginx configuration when a proxy is added.
- The login-CSRF fix above awaits a decision.
- Manual accessibility checks (VoiceOver, NVDA, password managers, Windows High Contrast, real browser zoom) remain **pending**; no assistive technology was available in this environment, and none was claimed.

## 9. Modified files

Application: `backend/app/common/ratelimit.py`, `backend/app/core/deps.py`, `backend/app/modules/auth/deps.py`, `backend/app/modules/ingestion/deps.py`.
Tests: `backend/tests/unit/test_rate_limit_key.py` (new), `backend/tests/integration/test_refresh_tokens.py`, `backend/tests/integration/test_auth_flow.py`.
Docs: `docs/security.md`, `docs/configuration.md`, `docs/KNOWN-LIMITATIONS.md`; new `docs/DAY-35-AUTH-SECURITY-REVIEW.md`, `docs/DAY-35-LOCKOUT-DESIGN-PROPOSAL.md`, `docs/DAY-35-ADMIN-MFA-DESIGN-NOTE.md`, `docs/DAY-35-REPORT.md`.
Outside the repo (not part of it): `/tmp/d35/*.mjs` experiment scripts.

---

## 10. Follow-up pass (approved by the owner): login Origin guard, CI timeout, commit and push

Sections 1-9 above are the state before this pass and are kept as written. Where they say the login fix or the timeout change was "not implemented", this section supersedes them.

**Login Origin validation (implemented).** `require_trusted_login_origin` (`backend/app/modules/auth/deps.py`) is a dependency on `POST /auth/login`, after the rate limiter and before any credential check. It reuses the same allow-list as refresh and logout (`SOC_CORS_ALLOWED_ORIGINS`, case-insensitive exact match). A refused request is a 403 `Cross-site request rejected.`, audited as `authz.denied` with reason `origin_not_allowed` (no credentials in the record), and **never counts as a failed password or toward lockout**. Login, refresh, lockout and token semantics are otherwise unchanged; no portal hint is read.

**Deliberate deviation from the refresh/logout policy: a *missing* `Origin` is accepted on login.** Refresh and logout reject it because they are cookie-authenticated browser calls. Login is also the entry point for non-browser callers that send no `Origin`: the documented `curl` login (`docs/setup.md`), the collector's contract tests (run in CI), its lab scripts, and the integrations described in `docs/integrations.md` and `docs/aporia-integration.md`. Requiring it would break all of them, and CSRF needs a browser, which always sends `Origin` on a cross-site POST. A present-but-untrusted value (including `null`, empty and malformed) is refused. A browser or extension that strips `Origin` would be covered only by the two earlier layers (JSON-only parsing, CORS preflight). Both were already pinned by tests.

**Tests** (`backend/tests/integration/test_auth_flow.py`, 18 new cases plus one updated):
- trusted origin, a case variant, and a missing origin: login succeeds with a cookie;
- 11 refused values: foreign host, same host with other port or scheme, trailing slash, trailing space, a list, a look-alike subdomain, `null`, `garbage`, `*`, empty: all 403, no cookie or token, audited, no credentials in the audit row;
- eight forged attempts with a wrong password followed by a legitimate login: not locked, no `auth.lockout` and no `auth.login.failure` rows;
- a trusted origin with a wrong password still gets the generic 401 and is counted;
- a form-encoded login from a foreign origin is refused at the origin check;
- refresh and logout still require `Origin` (unchanged);
- the Day 35 cross-site test now asserts both layers independently: foreign `Origin` gives 403; the same bodies with no `Origin` still give 422 (JSON-only parsing).
**Mutation check:** removing the dependency made 14 tests fail; restored.

**CI.** Backend job `timeout-minutes` raised from 30 to 45 with a comment recording that the 2026-12-17 run took 28m19s for 1,906 tests and 29m58s for the job. No test was split, skipped or disabled.

**Verification (local, throwaway MongoDB on `127.0.0.1:27018`; Compose stack and volumes untouched).**

| Check | Result |
|---|---|
| `ruff check`, `ruff format --check`, `mypy` | clean |
| **Full backend suite** (`pytest --cov`) | **1959 passed in 20m35s**, coverage 96% |
| Collector contract tests (real backend code, no `Origin` on login) | 57 passed |
| Playwright `real-backend` (browser login through the dev proxy with the guard on) | 21 passed |
| Frontend, mocked Playwright | not re-run: no frontend file changed |

Cleanup after the runs: no leftover databases or credentials file, nothing listening on the harness ports.

## 11. CI failure on the merged head, and the fix (a latent test race)

CI run `50327762373` on `b06dd66` (and the PR's own run) failed one job: **Browser tests (Playwright, real backend)**, 20 of 21 passed. The failing test was `an administrator whose session ends returns to the administrator sign-in and resumes` (Day 33); it timed out clicking the sidebar "Audit" link.

**Diagnosis, from the uploaded failure artifact and a reproduction:** the failure screenshot and page snapshot show the page already on "Administrator sign-in" with "Your session has ended", before the click. The product was right; the test lost a race. A scratch test (deleted, never committed) deactivated the same account and made no click: the page left `/admin` **by itself 271 ms later**. The write is pushed to the open administration page; it refetches users and API keys, gets a real 401, its refresh is refused, and the session ends. The old test assumed its click would arrive first. It did in earlier local and CI runs by timing, so the test was latent-racy since Day 33 and my earlier "21 passed" reports did not reveal it. The merge brought newer dependencies (react-query, router, vite); I did not establish whether they changed the timing, only that the dependence on timing was the defect. Backend, Collector, Frontend, mocked Playwright, Docker and gitleaks all passed on the same run.

**Fix (test only; no product code, no assertion weakened):**
- The click-path test now blocks only the live-update stream (`**/api/v1/stream`), so the first request after the deactivation is the click and gets the real 401, as the test always intended; every later assertion is unchanged (correct portal, notice, standalone page, same administrator resumes at `/audit`).
- A new test covers the push path that the old one accidentally raced against: no click, the page ends the session itself, and the same administrator resumes at `/admin`, the page they were on. It waits by assertion, never by a fixed delay.
- Locally: both tests plus the analyst expiry test passed **18 of 18** over 6 repeats; the whole real-backend project passes **22**, and cleanup left no databases or credentials file.
