# 0011. Refresh-token implementation (extends ADR-0004)

- Status: Accepted
- Date: 2026-12-01

## Context

ADR-0004 chose short-lived JWT access tokens plus rotating opaque refresh tokens. This
records the concrete policy and the security design that implements it.

## Decision

**Lifetimes.** 8-hour idle expiry (slides on each rotation) and a 30-day absolute expiry fixed
when the token family is created. Rotation never extends the absolute limit. The cookie's
`Max-Age` is the smaller of the idle window and the time left before the absolute limit.

**Storage.** `refresh_tokens` holds `token_hash` (SHA-256 of a 256-bit `token_urlsafe(32)`
value, unique), `family_id`, `user_id`, `family_started_at`, `idle_expires_at`,
`absolute_expires_at`, `used_at`, `revoked_at`/`revoked_reason`, client IP and a truncated
user agent. The raw token exists only in the cookie. A TTL index purges documents one day
after the absolute expiry.

**Cookie.** `soc_refresh`; `HttpOnly`; `SameSite=Strict`; `Path=/api/v1/auth` so it is only
sent to login/refresh/logout; `Secure` always in production (a startup guard rejects
`SOC_REFRESH_COOKIE_SECURE=false` there). In development/test `Secure` defaults off so plain
`http://localhost` works (Safari does not store `Secure` cookies on http); it can be forced on
with `SOC_REFRESH_COOKIE_SECURE=true`. The `__Host-` prefix is not used: it requires
`Path=/`, which would expose the cookie to every endpoint.

**CSRF** (refresh and logout, the only cookie-authenticated endpoints), layered with
`SameSite=Strict`: required `X-Requested-With: soc-lite` header (forces a CORS preflight that
only allow-listed origins pass); `Origin` must be in `SOC_CORS_ALLOWED_ORIGINS` and is
required; `Sec-Fetch-Site: cross-site` is rejected. Failures are 403 and audited as
`authz.denied`, and do not consume the token. A double-submit token was rejected because it
needs a JS-readable cookie to survive a page reload, which fails cross-origin in development.

**Rotation and reuse.** Rotation is one atomic conditional update (`used_at` unset, not
revoked, inside both expiries), so exactly one concurrent request wins. A second presentation
of a used token:
- within `SOC_REFRESH_REUSE_GRACE_SECONDS` (10): treated as a concurrent request (two tabs).
  Response is 409, no cookie change, no revocation. The loser never receives credentials, so a
  thief inside the window gains nothing;
- after the grace window: reuse. The whole family is revoked and
  `auth.refresh.reuse_detected` is audited.
Revoked or expired tokens get a plain 401. Every 401 from refresh clears the cookie.

**Revocation.** Logout revokes the presented token's family (idempotent, audited, clears the
cookie). All of a user's families are revoked on password change, role change, deactivation
(and reactivation, so old sessions are not resurrected) and CLI admin password recovery,
audited as `auth.sessions_revoked` with a count. Refresh also re-reads the user: inactive
users, or families older than `tokens_valid_from`, are revoked (backstop if a hook is missed).
Access tokens already issued remain valid until `exp` (15 minutes) unless `tokens_valid_from`
rejects them, as before.

**Other.** Per-IP rate limit on refresh/logout; `Cache-Control: no-store` on cookie responses;
the login response body is unchanged. Audit records never contain token values.

## Consequences

- Reload no longer signs the user out once the frontend calls `/auth/refresh` (separate batch).
- The frontend origin must be in `SOC_CORS_ALLOWED_ORIGINS` for refresh to work.
- Behind a TLS-terminating proxy the cookie is `Secure`, so the browser must reach the site via
  https in production.
- Multiple devices have independent families; logout affects only the current one.

## Alternatives considered

- Double-submit CSRF token: see above.
- Revoking the family on any concurrent reuse: would sign users out on benign multi-tab races.
- Server-side sessions only: ADR-0004.
