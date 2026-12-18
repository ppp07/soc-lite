# Administrator MFA: design note (proposal, not implemented)

Status: short note for owner review. Nothing here is built. Context: no MFA exists; the review ([DAY-35-AUTH-SECURITY-REVIEW.md](DAY-35-AUTH-SECURITY-REVIEW.md) item 4) rates it Medium for a public deployment.

## Scope and recommendation to discuss

Start with **administrators only**, using **TOTP** (RFC 6238; an authenticator app), because it needs no external service, works offline and is testable. WebAuthn/passkeys are stronger against phishing and could be added as a second factor type later; they are not a prerequisite. SMS and email codes are out of scope (no delivery channel, weaker).

## Enrolment

- An administrator enrols from an authenticated session: the server generates a random 160-bit secret, shows it once as a QR code and text, and stores it **encrypted** (a new server-side key, separate from the JWT secret) with `mfa_enabled=false` until the user proves it by submitting one valid code. Only then is MFA switched on.
- Enrolment, confirmation, removal and failures are audited (`auth.mfa.*`), never logging a secret or a code.
- Policy question for the owner: **optional per admin, or required for the admin role**? Required needs a safe first-login path (the existing admin may have no MFA yet) and a break-glass route.

## Login flow

1. `POST /auth/login` with a correct password for an MFA-enabled account returns **no session**: a short-lived (about 5 minutes), single-use, signed **challenge** bound to that user and client, with no refresh cookie and no access token.
2. `POST /auth/login/mfa` with the challenge and a TOTP (or recovery) code returns the normal tokens and starts the refresh family.
3. Throttling: the code step has its own per-challenge and per-account attempt limit (6 digits are guessable without it); a code is accepted once per time step (replay protection) with a one-step clock skew allowance.
4. The two sign-in pages need a second step in the shared `AuthForm` (code field, `autocomplete="one-time-code"`, announcements); the wrong-portal logic is unchanged because the session still only exists after both steps.

## Recovery codes

Ten single-use codes shown once at enrolment, stored only as hashes (like refresh tokens), each usable once, regenerating invalidates the old set, and each use is audited. They are the only self-service fallback. Loss of both authenticator and codes needs an **operator CLI reset** (same model as `reset-admin-password`: shell access is the authorization, audited as a system event). No email or support-desk recovery.

## Session handling

- MFA is checked at login only; refresh rotation is unchanged, so no code is asked on every refresh.
- Removing or resetting MFA, or regenerating recovery codes, revokes the user's refresh families and bumps `tokens_valid_from` (same mechanism as a password change).
- Sensitive operations could later require a recent MFA ("step-up"); not proposed now.
- Access tokens stay stateless; an `amr`-style claim is unnecessary because the server decides at login.

## Interaction with lockout

A correct password followed by wrong codes must not let an attacker lock the account indefinitely or learn the password's validity for free: the password step and the code step should count against separate limits, and the response for "wrong password" and "right password, MFA needed" must be distinguishable only to someone who has the password. See the lockout options paper.

## Testing

Unit: TOTP vectors from the RFC, skew window, replay rejection, recovery-code single use and hashing, secret never logged. Integration (real MongoDB): enrol, confirm, login challenge, expiry and single use of the challenge, throttling, reset revoking sessions, audit rows, RBAC unchanged for every route. Browser: keyboard and screen-reader behaviour of the second step on both sign-in pages (the manual accessibility checklist applies again).

## Risks and open decisions

Secret-encryption key management and rotation; clock skew on the server; the break-glass procedure for a sole administrator; whether MFA is required or optional; and the schema migration for existing users. This is an architectural change and needs approval before any implementation.
