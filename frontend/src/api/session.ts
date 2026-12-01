/**
 * The access token lives in module memory only: never localStorage/sessionStorage, so an XSS
 * bug cannot read it back from storage. A page reload restores the session through the
 * HttpOnly refresh cookie (ADR-0004 / ADR-0011), which JavaScript can never read.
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

/**
 * Exchanges the refresh cookie for a new access token. Registered by the auth layer (this module
 * must not import the HTTP client, which imports this one). Resolves to the new token, or null
 * when the session cannot be continued.
 */
/**
 * The refresh could not be completed for a TRANSIENT reason (offline, timeout, server error,
 * repeated conflicts), so we do not know whether the session is still valid. Callers must not
 * sign the user out for this; only a definite "no" (null) from the server ends a session.
 */
export class RefreshUnavailableError extends Error {
  constructor(cause?: unknown) {
    super(
      'The session could not be refreshed right now',
      cause === undefined ? undefined : { cause },
    )
    this.name = 'RefreshUnavailableError'
  }
}

type Refresher = () => Promise<string | null>
let refresher: Refresher | null = null
let inFlight: Promise<string | null> | null = null

export function setRefresher(fn: Refresher | null): void {
  refresher = fn
  if (fn === null) inFlight = null // a torn-down provider must not leak its attempt to the next
}

/**
 * Single-flight: however many requests hit a 401 at once, only one refresh is made (the server
 * rotates the cookie on every use, so a second concurrent call would be a conflict).
 */
export function refreshAccessToken(): Promise<string | null> {
  if (refresher === null) return Promise.resolve(null)
  inFlight ??= refresher().finally(() => {
    inFlight = null
  })
  return inFlight
}
