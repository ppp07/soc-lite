# Day 35 — Authentication security review (read-only)

| | |
|---|---|
| Branch / HEAD | `feat/day-32-standalone-login` at `fe783b4` (pushed); CI run `50112300339` was still in its backend job when this was written and was not touched |
| Method | **Code reading only.** No application code, test, configuration, dependency or deployment setting was changed. No secrets, `.env` or live system was accessed. Nothing below was *exploited*: every attack scenario is derived from reading the code and is labelled as such. |
| Status of this file | Uncommitted draft for review. |

**Key.** *Exists* = still present in the current code. *Type* = code defect, configuration/deployment, or product limitation. Priorities assume a **public or semi-public deployment**; for the documented local/demo deployment (loopback, one nginx hop) each is one step lower.

## Summary

| # | Item | Exists? | Type | Priority |
|---|---|---|---|---|
| 1 | Client-IP trust / `X-Forwarded-For` | Spoofing is handled correctly. **A TLS or CDN hop in front of nginx collapses every client into one rate-limit bucket** | Configuration | **High** (public) / Low (Compose as shipped) |
| 2 | Lockout denial of service | Yes, sustained by one IP at ~5 requests / 15 min per victim | Code (design) | **High** for admin accounts, Medium otherwise |
| 3 | No unlock mechanism | Partly: admin CLI recovery and API password change both clear it; there is no unlock action and no UI | Product limitation | Medium |
| 4 | No MFA, no self-service password recovery | Yes | Product limitation | Medium (Low for local use) |
| 5 | No HSTS / TLS in repo | Yes | Configuration | Medium (public) |
| 6 | Wrong-portal logout and refresh-family revocation | Works as designed; one audit-clarity gap | Code (minor) | Low |
| 7 | Access token valid after revocation | Yes, up to 15 min, by design | Product limitation | Low |
| 8 | Session revocation and audit consistency | Mostly consistent; three small gaps (N1–N3 below) | Code (minor) | Low |
| N1 | Per-IP limiter keys the full IPv6 address | New | Code | Medium |
| N2 | No per-username or global login throttle, so one request budget exists per IP only | New (related to 1, 2) | Code | Medium |
| N3 | Audit flooding by unauthenticated requests | New | Code | Low |
| N4 | Auth failure counter has no time decay | New | Code | Low |
| N5 | Login CSRF not investigated | Not investigated | — | Unrated |

**No Critical finding. No authentication bypass, privilege escalation or token-forgery path was found.** The most worthwhile fixes are #2 with N2 (the same machinery), and documenting #1 and #5 as deployment requirements.

---

## 1. Login rate limiter and `X-Forwarded-For`

**Code.** `core/deps.py:15-39` (`get_client_ip`), `modules/auth/deps.py:100-105` (`enforce_login_rate_limit`), `common/ratelimit.py`, `core/config.py:107-112`, `frontend/nginx/proxy.conf:4`, `docker-compose.yml:64`.

**What is right.** The header is believed only when the socket peer is inside `SOC_TRUSTED_PROXIES`, and then only the **last** entry. nginx sets `X-Forwarded-For $proxy_add_x_forwarded_for`, which *appends* the address it saw, so anything the client put earlier in the header is ignored. A client cannot choose its own rate-limit bucket through the shipped nginx. Malformed values fall back to the peer. The backend port is not published; only nginx, on `127.0.0.1:8080`, is. `tests/unit/test_client_ip.py` covers the resolver.

**What is wrong (configuration).** The design assumes **exactly one trusted hop**. A public deployment almost always adds a second (TLS terminator, load balancer or CDN) in front of the SPA nginx. Then `$remote_addr` in nginx is that proxy, nginx appends it, and the backend sees one "client" for everybody.
- *Scenario (derived, not run):* behind a CDN, one attacker sending 10 bad logins a minute exhausts the single shared bucket (`login_rate_limit_per_minute=10`), so **every legitimate login gets 429**. Audit records and the refresh-token records (which store the issuing IP) also hold the proxy address, which makes the audit trail useless for attribution.
- The Compose default `SOC_TRUSTED_PROXIES` is all three RFC 1918 ranges. That is fine inside the private Compose network but means any compromised sibling container could set the header freely toward the backend; it is a trust assumption, not a bug.

**Remediation.** Configuration plus documentation, no code change needed: in the SPA nginx add `set_real_ip_from <front proxy CIDR>; real_ip_header X-Forwarded-For; real_ip_recursive on;` (or `proxy_protocol`), so `$remote_addr` becomes the true client before nginx appends it; document this as a **mandatory step when adding a front proxy** in `docs/configuration.md` and `docs/security.md`; narrow the Compose default to the actual network if known.
**Tests.** Integration test: two clients from different peers/XFF values get independent login buckets; a spoofed leading XFF entry does not change the bucket. A deployment smoke check (not a unit test) that the audit IP is not the proxy address.
**Priority: High** for a public deployment (availability of sign-in), **Low** as shipped.

## 2. Account lockout denial of service

**Code.** `modules/auth/service.py:56-92`, `modules/users/repository.py:97-116`, `core/config.py` (`login_max_failures=5`, `login_lockout_minutes=15`).

**Exists.** Five consecutive wrong passwords lock the account for 15 minutes; during the lock even the correct password fails with the generic message (the response is identical, so this is not itself an enumeration oracle). The counter resets to 0 when the lock is set, and failures during the lock are neither counted nor extended.
- *Scenario (derived):* usernames are guessable (`admin`) or appear in audit-style places. One IP sends 5 bad attempts, waits for the lock to expire and repeats. That is about 5 requests per 15 minutes per victim, far below the 10/min IP limit, so it is **sustainable indefinitely from one address**, and nothing alerts on it beyond `auth.lockout` rows. If the target is the **only administrator**, administration is unavailable until the operator uses the CLI (see 3). Analysts lose sign-in during incident response, which is exactly when a SOC needs it.
- It also gives each account about 480 guesses/day against its password; acceptable against the 12-character policy, noted for completeness.

**Type.** Code/design. This is the standard trade-off of per-account lockout.

**Remediation (proportionate).** Do not remove lockout. Options, smallest first: (a) make the lock **keyed on (username, client IP)** as well as per account, so a remote attacker locks only their own address; legitimate users on other addresses are unaffected; (b) exponential backoff with a short cap (for example 1, 2, 5, 15 minutes) instead of a flat 15; (c) **exempt a correct password from a lock that was set by other IPs**, which is more complex and changes the "locked" semantics, so it needs a design note first. Recommend (a)+(b) after reporting scope.
**Tests.** An attacker IP's 5 failures do not block the same user from a different IP; the lock still blocks the attacker IP; backoff steps; the existing `test_account_locks_after_repeated_failures_even_for_correct_password` is updated, not weakened.
**Priority: High for admin accounts, Medium otherwise.**

## 3. No unlock mechanism

**Code.** Unlock paths that exist: `modules/users/repository.py:80-95` (`reset_admin_password`, CLI `reset-admin-password`, admins only, also revokes sessions and audits); `modules/users/service.py:127-133` (an admin setting a new password through `PATCH /users/{id}` clears `failed_login_count` and `locked_until`). Reactivating an account does **not** clear a lock.

**Exists, partly.** An operator can unlock an administrator (CLI), and an administrator can unlock anyone by setting a new password through the API. There is no "unlock" action, the UI offers no password editing (`docs/frontend.md`), and the only way to unlock without changing a password is to wait. Unlocking is not audited as its own event.
**Type.** Product limitation; the DoS in 2 makes it matter.
**Remediation.** A narrow `POST /users/{id}/unlock` (admin only, idempotent, audited as `auth.unlock` with actor and target) plus a button on the Administration page. Include it in the same change as 2(a). Keep the CLI as the last resort.
**Tests.** Admin unlocks a locked user and the next correct login succeeds; non-admins get 403; the audit row exists; unlocking a non-locked user is a no-op.
**Priority: Medium.**

## 4. No MFA and no self-service password recovery

**Exists.** No TOTP/WebAuthn, no recovery flow. Passwords change only via an administrator (`PATCH /users/{id}`) or the admin CLI. This is a **product limitation**, deliberate and documented since Day 31 (R3).
**Impact.** A single phished or reused password is a full account compromise, including the administrator. An analyst who forgets a password depends on an admin.
**Remediation.** Not a Day 35 change. MFA (TOTP) for administrators is the proportionate first step and an architectural change (new credential store, enrolment, recovery codes, login flow with a second step). It needs a design note before code. Email-based recovery should wait until there is a delivery channel; admin-set passwords with forced change on first use is a smaller interim improvement.
**Tests.** Deferred to the design.
**Priority: Medium** for a public deployment (High if administrators are internet-reachable); Low for the local demo.

## 5. No HSTS and no TLS in the repository

**Code.** `frontend/nginx/default.conf` (plain HTTP on 8080), `frontend/nginx/security-headers.conf` (no `Strict-Transport-Security`). `core/config.py` forces the refresh cookie `Secure` when `SOC_ENVIRONMENT=production`.
**Exists.** Yes. In `production` the cookie is `Secure`, so signing in over plain HTTP silently fails to persist the session; behind a TLS terminator it works. HSTS is the terminator's job.
**Type.** Configuration/deployment.
**Remediation.** Document that the terminator must send `Strict-Transport-Security: max-age=31536000; includeSubDomains` (add `preload` only deliberately), redirect HTTP to HTTPS and pass `X-Forwarded-Proto`; optionally add the header in nginx guarded by `$http_x_forwarded_proto = https` using a `map`, since HSTS sent over plain HTTP is ignored. In non-production over plain HTTP the cookie is **not** `Secure`; that is acceptable only on loopback.
**Tests.** A config test that the HSTS header is present when the forwarded-proto map is https (if added); otherwise a deployment checklist item.
**Priority: Medium** (public), n/a for loopback.

## 6. Wrong-portal logout and refresh-family revocation

**Code.** `frontend/src/features/auth/AuthProvider.tsx:155-170` (`signIn` with `requireRole`), `modules/auth/service.py:logout`, `modules/auth/refresh_service.py:revoke_presented`, `modules/auth/router.py:logout`.
**Behaviour verified earlier by tests (Day 33) and re-read now.** The admin entrance performs a normal `/auth/login`, then calls the normal `/auth/logout` if the server-reported role is not admin. The family is revoked server-side and the revoked cookie is refused afterwards; if revocation cannot be confirmed the UI says so and offers no form. This is a **UX entrance, not a security boundary**; every admin API call is authorized by the server regardless.
**Gaps (minor, code).**
- The server cannot tell a wrong-portal attempt from a normal login followed by a sign-out: audit shows `auth.login.success` then `auth.logout`, and the family's `revoked_reason` is `"logout"`. An analyst probing the admin entrance leaves no distinguishing trace.
- During the brief window between the login response and the logout, a valid 15-minute access token exists inside the page's memory (see 7).
**Remediation.** Sending a client-supplied "portal" hint is not recommended (client-controlled, more surface). Either accept the limitation and document it, or record a server-side reason on the revocation. Low value; do nothing unless an audit use case appears.
**Tests.** Existing real-backend tests already prove revocation. Nothing to add.
**Priority: Low.**

## 7. Access token valid after refresh-family revocation

**Code.** `modules/auth/deps.py:get_current_user`, `modules/auth/service.py:logout`; `core/security.py` (`access_token_ttl_minutes`, default 15).
**Exists.** Logout and family revocation do not set `tokens_valid_from` and there is no token deny-list, so a copy of an access token remains valid until `exp` (at most 15 minutes, configurable 1-60). Deactivation, role change and password change **do** invalidate immediately through `tokens_valid_from`, and the user's role and active flag are re-read from the database on every request. On logout the user's open event streams are closed, but a held token could reconnect to the stream or call APIs until `exp`.
**Impact.** Requires an attacker who already holds the token. The token lives only in page memory (no storage, never in the cookie), so exposure needs XSS or a compromised browser, and the CSP forbids inline script. Low in practice.
**Type.** Product limitation (stateless access tokens, ADR-0004).
**Remediation.** Keep as is and state it. If the window must shrink, lower `SOC_ACCESS_TOKEN_TTL_MINUTES` (for example 5); a per-token deny-list is disproportionate. A cheap code option: have logout also bump `tokens_valid_from`, **but that would sign the user out of all their other devices' access tokens** (their refresh would then also be revoked as "user state"), so it conflicts with the current "logout leaves other devices signed in" test and should not be done.
**Tests.** Add a test that *pins* the current behaviour (an access token issued before logout still authorizes until expiry) so a future change is deliberate.
**Priority: Low.**

## 8. Session revocation and audit-logging consistency

**Verified consistent.** Reuse detection revokes the family and audits `auth.refresh.reuse_detected`; password change, deactivation, reactivation, role change and the admin CLI recovery revoke all families and audit `auth.sessions_revoked` with the family count; failures are audited with a reason and a username capped at 64 characters; credentials are never logged.
**Gaps found (all small).**
- **N-audit-a.** `auth.logout` records `actor_id` but no `actor_role` (login records both); a logout with no valid cookie is recorded with no actor at all.
- **N-audit-b.** Admin-driven revocations do **not** call `disconnect_user`; open streams persist until the periodic user re-check (`sse_heartbeat_seconds`, default 20 s). Acceptable, but undocumented.
- **N-audit-c.** Family revocations caused by `refresh` finding the user inactive or demoted (`user_state`) emit a generic `auth.refresh.failure`, not `auth.sessions_revoked`, so counting revoked sessions from the audit log undercounts.
**Remediation.** Add `actor_role` to logout where a user is known; document the stream window; optionally emit `auth.sessions_revoked` on the `user_state` path.
**Tests.** Audit-row assertions on logout (actor and role) and on the `user_state` revocation.
**Priority: Low.**

---

## New findings

**N1. The limiter keys the full IPv6 address** (`common/ratelimit.py:check(key)` receives `get_client_ip` output unmodified). An attacker with a routable IPv6 /64 (the usual residential allocation) has 2^64 distinct "clients" and can bypass the per-IP login and refresh limits entirely. The impact is bounded by lockout (2), which then becomes the only brake. *Code.* Fix: key IPv6 on its /64 prefix in the limiter (not in the audit record). *Tests:* two addresses in one /64 share a bucket; IPv4 unchanged. **Medium.**

**N2. No per-username or global login throttle.** The only login throttle is per IP; many IPs can drive unlimited Argon2 verifications (CPU/memory; run in a thread pool off the event loop, so the server stays responsive but saturates) and unlimited password guesses across *different* accounts. Lockout only caps guesses per account. *Code.* Fix: a global (all-IP) ceiling on concurrent or per-minute verifications, and the (username, IP) keying in 2. *Tests:* a global cap returns 429 without touching the database. **Medium.**

**N3. Audit flooding.** Every failed login and every unauthenticated logout writes an audit row; at 10 and 30 per minute per IP (many IPs, or one IPv6 /64) this can grow the audit collection without bound and bury real events. *Code.* Fix: a global audit rate guard for anonymous failure events with a counter row ("N similar events suppressed"), or at least retention guidance. **Low.**

**N4. The failure counter has no time decay.** `failed_login_count` only resets on success or when the lock is set. Five typos spread over months lock a real user at the fifth, with no warning. *Code.* Fix: store `last_failed_at` and reset the counter when it is older than a window (for example 15 minutes). **Low.**

**N5. Login CSRF was not investigated.** `POST /auth/login` has no Origin check (refresh and logout do). Cross-site JSON posts need a CORS preflight that only allow-listed origins pass; whether a `text/plain` form post can reach the JSON parser depends on the framework's content-type strictness and was not tested. If it can, the effect would be signing a victim into the attacker's account. **Needs a short experiment**, not a rating.

---

## Prioritized remediation plan

| Order | Change | Scope | Risk | Notes |
|---|---|---|---|---|
| 1 | Document the front-proxy requirement (`set_real_ip_from` / `real_ip_header`) and HSTS in `docs/configuration.md`, `docs/security.md`, a deployment checklist (items 1 and 5) | Docs only | None | Do first; removes the High (public) availability risk without code |
| 2 | Lockout keyed on (username, IP) with capped backoff, **plus** `POST /users/{id}/unlock` and a button (items 2 and 3, N2 partly) | Backend + small UI + tests | Medium: changes login semantics; needs a design note and owner approval | The most valuable code change |
| 3 | IPv6 /64 limiter keying (N1) and a global verification ceiling (N2) | Small backend change + tests | Low | Quick and testable |
| 4 | Audit consistency (8): logout `actor_role`, `user_state` revocation event, document stream window | Small | Low | Mechanical |
| 5 | Counter decay (N4); experiment for N5 | Small | Low | |
| 6 | Pin access-token-after-logout behaviour in a test (7) | Test only | None | |
| 7 | Admin MFA design note (4) | Architecture | High | Not before a design review |

**Regression tests listed per item above are proposed, not written.** None of this was implemented, per the instruction for this phase. Proposed first step on your approval: items 1, 3 and 6 (documentation, IPv6 keying and the pinning test) are low-risk and need no architectural decision; item 2 needs your sign-off on the semantics first.
