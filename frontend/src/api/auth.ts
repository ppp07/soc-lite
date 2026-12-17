import { z } from 'zod'

import { ApiError } from './errors'
import { request } from './http'
import { RefreshUnavailableError } from './session'
import { sessionUserSchema, tokenResponseSchema } from './schemas/workflow'

export type TokenResponse = z.infer<typeof tokenResponseSchema>

/** POST /auth/login. Sends no token; a 401 here means bad credentials, not an expired session. */
export const login = (username: string, password: string, signal?: AbortSignal) =>
  request('/auth/login', {
    method: 'POST',
    body: { username, password },
    schema: tokenResponseSchema,
    auth: false,
    signal,
  })

export const fetchMe = (signal?: AbortSignal) =>
  request('/auth/me', { schema: sessionUserSchema, signal })

/**
 * The refresh endpoints are authenticated by an HttpOnly cookie the browser attaches itself, and
 * protected against CSRF by this header together with the browser's own `Origin` (ADR-0011).
 */
const CSRF_HEADERS = { 'X-Requested-With': 'soc-lite' } as const
const RETRY_DELAY_MS = 500
const MAX_ATTEMPTS = 3

const wait = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))

/** Failures that say nothing about whether the session is valid. */
function isTransient(error: ApiError): boolean {
  if (error.kind === 'network' || error.kind === 'timeout' || error.kind === 'parse') return true
  const status = error.status
  return (
    status === 409 || status === 429 || status === 408 || (status !== undefined && status >= 500)
  )
}

/**
 * POST /auth/refresh.
 *  - resolves to the new session on success;
 *  - resolves to null when the server definitively says there is no usable session (401/403 or
 *    another client error): the cookie is missing, expired, revoked or reused;
 *  - throws {@link RefreshUnavailableError} when it could not be determined (offline, timeout,
 *    5xx, 429, or another tab still rotating the cookie) after a few bounded attempts. The caller
 *    must keep the user signed in and try again later.
 * Attempts are bounded (3, with a growing pause), so this can never loop forever.
 */
export async function refreshSession(
  signal?: AbortSignal,
  retryDelayMs = RETRY_DELAY_MS,
): Promise<TokenResponse | null> {
  let last: unknown
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    try {
      return await request('/auth/refresh', {
        method: 'POST',
        schema: tokenResponseSchema,
        auth: false,
        headers: CSRF_HEADERS,
        signal,
      })
    } catch (error) {
      if (!(error instanceof ApiError) || error.kind === 'aborted') throw error
      if (!isTransient(error)) return null
      last = error
      if (attempt < MAX_ATTEMPTS) await wait(retryDelayMs * attempt)
    }
  }
  throw new RefreshUnavailableError(last)
}

/**
 * POST /auth/logout: revokes the refresh-token family and clears the cookie.
 * Resolves to `true` only when the server ACKNOWLEDGED it (204); `false` for any failure
 * (offline, timeout, 4xx such as a CSRF refusal, 5xx), in which case the server-side family is
 * still live until it expires. Never throws and never reports anything about the cookie itself.
 */
export async function logoutConfirmed(): Promise<boolean> {
  try {
    await request('/auth/logout', {
      method: 'POST',
      schema: z.undefined(),
      auth: false,
      headers: CSRF_HEADERS,
    })
    return true
  } catch {
    return false
  }
}

/** Best-effort sign-out for callers that do not need the outcome (the local session ends anyway). */
export async function logout(): Promise<void> {
  await logoutConfirmed()
}
