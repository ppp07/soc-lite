import { expect, type APIResponse, type PlaywrightWorkerArgs } from '@playwright/test'

import type { Account } from './accounts'

type Playwright = PlaywrightWorkerArgs['playwright']

const PORT = process.env.E2E_WEB_PORT ?? '5174'
export const BASE_URL = `http://localhost:${PORT}`
const REFRESH_COOKIE = 'soc_refresh'
/** The two headers the refresh and logout endpoints require (CSRF guard); the browser sends the same. */
const CSRF = { 'X-Requested-With': 'soc-lite', Origin: BASE_URL }

/** Pull the refresh cookie VALUE out of a response. Test-side only: never logged or attached. */
export function refreshCookieFrom(headers: { name: string; value: string }[]): string | null {
  for (const h of headers) {
    if (h.name.toLowerCase() === 'set-cookie' && h.value.startsWith(`${REFRESH_COOKIE}=`)) {
      return h.value.split(';')[0]?.slice(REFRESH_COOKIE.length + 1) ?? null
    }
  }
  return null
}

async function once<T>(
  playwright: Playwright,
  headers: Record<string, string>,
  run: (api: Awaited<ReturnType<typeof playwright.request.newContext>>) => Promise<T>,
): Promise<T> {
  // A fresh context per call: no shared cookie jar, so the cookie sent is exactly the one given.
  const api = await playwright.request.newContext({ baseURL: BASE_URL, extraHTTPHeaders: headers })
  try {
    return await run(api)
  } finally {
    await api.dispose()
  }
}

export interface ApiSession {
  token: string
  refresh: string
  userId: string
  role: string
}

export async function apiLogin(playwright: Playwright, account: Account): Promise<ApiSession> {
  return once(playwright, { Origin: BASE_URL }, async (api) => {
    const res = await api.post('/api/v1/auth/login', {
      data: { username: account.username, password: account.password },
    })
    expect(res.status(), 'API login').toBe(200)
    const body = (await res.json()) as {
      access_token: string
      user: { id: string; role: string }
    }
    const refresh = refreshCookieFrom(res.headersArray())
    expect(refresh, 'refresh cookie issued').not.toBeNull()
    return {
      token: body.access_token,
      refresh: refresh ?? '',
      userId: body.user.id,
      role: body.user.role,
    }
  })
}

/** Returns the HTTP status of a login attempt (used for the lockout test). */
export async function apiLoginStatus(
  playwright: Playwright,
  username: string,
  password: string,
): Promise<number> {
  return once(playwright, { Origin: BASE_URL }, async (api) => {
    const res = await api.post('/api/v1/auth/login', { data: { username, password } })
    return res.status()
  })
}

export async function apiRequest(
  playwright: Playwright,
  token: string | null,
  method: 'GET' | 'POST' | 'PATCH',
  path: string,
  data?: unknown,
): Promise<{ status: number; body: unknown }> {
  return once(
    playwright,
    token === null ? { Origin: BASE_URL } : { Origin: BASE_URL, Authorization: `Bearer ${token}` },
    async (api) => {
      const res: APIResponse = await api.fetch(path, {
        method,
        ...(data === undefined ? {} : { data }),
      })
      let body: unknown = null
      try {
        body = await res.json()
      } catch {
        body = null
      }
      return { status: res.status(), body }
    },
  )
}

/** Present a refresh cookie to the real server. 200 = family alive (and the cookie rotates). */
export async function refreshWith(
  playwright: Playwright,
  cookie: string,
): Promise<{ status: number; next: string | null }> {
  return once(playwright, { ...CSRF, Cookie: `${REFRESH_COOKIE}=${cookie}` }, async (api) => {
    const res = await api.post('/api/v1/auth/refresh')
    return { status: res.status(), next: refreshCookieFrom(res.headersArray()) }
  })
}
