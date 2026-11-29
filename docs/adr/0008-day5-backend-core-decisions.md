# 0008. Backend core: scoped decisions for authentication, ingestion and event storage

- Status: Accepted
- Date: 2026-11-29

## Context

Day 5 delivered the MongoDB integration, authentication, RBAC, API-key ingestion and event
storage together. Several details in the Day 1 designs ([ADR-0004](0004-jwt-with-rotating-refresh-tokens.md),
[database-schema.md](../database-schema.md), [api.md](../api.md)) needed narrowing or a
concrete choice to ship a safe first version.

## Decision

1. **Refresh-token rotation is deferred.** Human users get only the 15-minute access token
   from `POST /auth/login` (ADR-0004 parameters for the JWT are unchanged: `sub`, `role`,
   `exp`, `iat`, `jti`, `iss`, `aud`, algorithm pinned to HS256). There is no refresh cookie, no
   `refresh_tokens` collection and no logout endpoint yet. ADR-0004 remains the target design
   and is implemented with the frontend login (roadmap Day 8). Until then a session simply ends
   after 15 minutes.
2. **Authority lives in the database, not the token.** Role and `is_active` are re-read on
   every request, so demotion or deactivation applies immediately. This substitutes for token
   revocation until refresh tokens exist.
3. **No public registration.** The first administrator is created with
   `python -m app.cli create-admin` (interactive password prompt, refuses when an active admin
   already exists unless `--force`). Further users are created by admins.
4. **Machine ingestion uses API keys, humans use JWT.** The two credential types are not
   interchangeable. Keys are `soclite_<8 hex prefix>_<secret>`, stored as SHA-256 only, shown
   once, scoped (`ingest:write`), revocable.
5. **Event model is a hybrid.** A closed `category` enum (`authentication`, `network`, `web`,
   `process`, `file`, `system`, `other`) and a validated, flexible `action` name
   (`^[a-z0-9][a-z0-9._-]{0,63}$`). Severity is the string enum `info|low|medium|high|critical`
   (the frontend vocabulary) with a stored numeric `severity_rank` for range queries and sort.
   Source/destination are flat `source_ip` / `destination_ip` fields. The nested `source{}`,
   `user{}`, `host{}`, `http{}` objects and the 0-10 severity of the Day 1 schema are
   **not** adopted yet; parsing and normalization (roadmap Days 12-13) may introduce them in a
   new ADR.
6. **Rate limiting is in-process.** A sliding-window limiter in memory (login per client IP,
   ingestion per API key counted in events, failed-key attempts per client IP). State resets on
   restart and is not shared across workers, consistent with the single-process model of
   [ADR-0002](0002-in-process-event-bus.md). `slowapi` is not used.
7. **Structured JSON ingestion only.** Day 5 stores events submitted as validated JSON. The
   `raw_logs` collection, parsers, file/syslog collectors and the event bus remain future work.
8. **Least-privilege database account.** The backend connects as an application user with
   `readWrite` on one database; the MongoDB root account is used only for administration.

## Consequences

- Smaller attack surface and review burden for the first authenticated release.
- Behind a reverse proxy every client appears with the proxy's address unless
  `SOC_TRUSTED_PROXIES` lists it; only then is `X-Forwarded-For` honoured, and only its last
  entry (the one the directly connected proxy appended; a single trusted hop). Earlier entries
  are client-controlled and ignored. Compose trusts the private ranges its internal network uses. With the setting empty the
  header is never trusted. Failed-key throttling applies only to callers presenting a bad key, so
  valid collectors are not blocked by another client's failures.
- Account lockout is a deliberate denial-of-service trade-off: an attacker who knows a username
  can lock that account for `SOC_LOGIN_LOCKOUT_MINUTES`. Per-IP throttling limits how quickly.
- Existing Docker volumes need `scripts/create-mongo-app-user.sh` once (the init script only
  runs on an empty volume).
- Password changes, deactivation and reactivation set `tokens_valid_from` on the user, so tokens
  issued before then are rejected (same-second tokens included). Other tokens stay valid until
  `exp`.
- Known, deliberately deferred items and their mitigations are tabulated in
  [security.md](../security.md#known-limitations-and-mitigations-day-5).
- A lost `SOC_JWT_SECRET` or a rotation invalidates all access tokens (acceptable at 15 minutes).

## Alternatives considered

- **Implement refresh rotation now:** larger change (cookies, CSRF, token families) with no
  consumer before the frontend login.
- **JWT for ingestion:** short-lived human tokens are a poor fit for long-running collectors.
- **Adopt the nested Day 1 event schema immediately:** premature without parsers to populate it.
- **`slowapi`:** extra dependency for a need a small tested class covers.
