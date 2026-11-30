/**
 * The access token lives in module memory only: never localStorage/sessionStorage/cookies, so
 * an XSS bug cannot read it back from storage and it vanishes on reload (ADR-0010). The cost is
 * that a page reload signs the user out, until refresh tokens exist.
 */

type Listener = () => void

let token: string | null = null
let onUnauthorized: Listener | null = null

export const getAccessToken = (): string | null => token

export function setAccessToken(value: string | null): void {
  token = value
}

/** The auth provider registers here to learn that the server rejected our token (401). */
export function setUnauthorizedHandler(handler: Listener | null): void {
  onUnauthorized = handler
}

/**
 * The server rejected `rejectedToken`. Only that token's session ends: if the user has since
 * signed out and someone else signed in, a late 401 for the old request must not touch the new
 * session.
 */
export function notifyUnauthorized(rejectedToken: string): void {
  if (token !== rejectedToken) return
  token = null
  onUnauthorized?.()
}
