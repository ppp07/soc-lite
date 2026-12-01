import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { z } from 'zod'

import { server } from '../test/server'
import { logout, refreshSession } from './auth'
import { RefreshUnavailableError } from './session'
import { request } from './http'
import {
  getAccessToken,
  refreshAccessToken,
  setAccessToken,
  setRefresher,
  setUnauthorizedHandler,
} from './session'

const schema = z.object({ ok: z.boolean() })
const BASE = '/api/v1'
const unauthorized = () => HttpResponse.json({ title: 'x' }, { status: 401 })

afterEach(() => {
  setAccessToken(null)
  setRefresher(null)
  setUnauthorizedHandler(null)
})

describe('silent refresh on 401', () => {
  it('refreshes once, replays the request with the new token and keeps the session', async () => {
    const seen: (string | null)[] = []
    server.use(
      http.post('*/api/v1/thing', ({ request: r }) => {
        const auth = r.headers.get('authorization')
        seen.push(auth)
        return auth === 'Bearer fresh' ? HttpResponse.json({ ok: true }) : unauthorized()
      }),
    )
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    setAccessToken('stale')
    setRefresher(() => {
      setAccessToken('fresh')
      return Promise.resolve('fresh')
    })
    await expect(
      request('/thing', { method: 'POST', body: { a: 1 }, schema, baseUrl: BASE }),
    ).resolves.toEqual({ ok: true })
    expect(seen).toEqual(['Bearer stale', 'Bearer fresh'])
    expect(handler).not.toHaveBeenCalled()
    expect(getAccessToken()).toBe('fresh')
  })

  it('shares ONE refresh between simultaneous 401s (the server rotates on every use)', async () => {
    server.use(
      http.get('*/api/v1/thing', ({ request: r }) =>
        r.headers.get('authorization') === 'Bearer fresh'
          ? HttpResponse.json({ ok: true })
          : unauthorized(),
      ),
    )
    setAccessToken('stale')
    const refresher = vi.fn(async () => {
      await new Promise((r) => setTimeout(r, 20))
      setAccessToken('fresh')
      return 'fresh'
    })
    setRefresher(refresher)
    const results = await Promise.all(
      [1, 2, 3, 4].map(() => request('/thing', { schema, baseUrl: BASE })),
    )
    expect(results).toHaveLength(4)
    expect(refresher).toHaveBeenCalledOnce()
  })

  it('ends the session when the refresh fails, and does not loop', async () => {
    let calls = 0
    server.use(
      http.get('*/api/v1/thing', () => {
        calls++
        return unauthorized()
      }),
    )
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    setAccessToken('stale')
    setRefresher(() => Promise.resolve(null))
    await expect(request('/thing', { schema, baseUrl: BASE })).rejects.toThrow()
    expect(calls).toBe(1)
    expect(handler).toHaveBeenCalledOnce()
  })

  it('ends the session when even the refreshed token is rejected (one replay only)', async () => {
    let calls = 0
    server.use(
      http.get('*/api/v1/thing', () => {
        calls++
        return unauthorized()
      }),
    )
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    setAccessToken('stale')
    setRefresher(() => {
      setAccessToken('fresh')
      return Promise.resolve('fresh')
    })
    await expect(request('/thing', { schema, baseUrl: BASE })).rejects.toThrow()
    expect(calls).toBe(2)
    expect(handler).toHaveBeenCalledOnce()
  })

  it('does NOT sign the user out when the refresh is only temporarily unavailable', async () => {
    server.use(http.get('*/api/v1/thing', unauthorized))
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    setAccessToken('stale')
    let attempts = 0
    setRefresher(() => {
      attempts++
      return Promise.reject(new RefreshUnavailableError())
    })
    await expect(request('/thing', { schema, baseUrl: BASE })).rejects.toThrow()
    expect(handler).not.toHaveBeenCalled() // still signed in
    expect(getAccessToken()).toBe('stale')
    // and the next request tries the refresh again (no permanent give-up, no tight loop)
    await expect(request('/thing', { schema, baseUrl: BASE })).rejects.toThrow()
    expect(attempts).toBe(2)
  })

  it('a later successful refresh recovers the session after an unavailable one', async () => {
    server.use(
      http.get('*/api/v1/thing', ({ request: r }) =>
        r.headers.get('authorization') === 'Bearer fresh'
          ? HttpResponse.json({ ok: true })
          : unauthorized(),
      ),
    )
    setAccessToken('stale')
    let calls = 0
    setRefresher(() => {
      if (++calls === 1) return Promise.reject(new RefreshUnavailableError())
      setAccessToken('fresh')
      return Promise.resolve('fresh')
    })
    await expect(request('/thing', { schema, baseUrl: BASE })).rejects.toThrow()
    await expect(request('/thing', { schema, baseUrl: BASE })).resolves.toEqual({ ok: true })
  })

  it('never replays a request with a different user’s token after a sign-in swap', async () => {
    const seen: (string | null)[] = []
    let release: () => void = () => undefined
    const gate = new Promise<void>((r) => {
      release = r
    })
    server.use(
      http.get('*/api/v1/slow', async ({ request: r }) => {
        seen.push(r.headers.get('authorization'))
        await gate
        return unauthorized()
      }),
    )
    const refresher = vi.fn(() => Promise.resolve('x'))
    setRefresher(refresher)
    setAccessToken('user-a')
    const pending = request('/slow', { schema, baseUrl: BASE }).catch((e: unknown) => e)
    setAccessToken('user-b')
    release()
    await pending
    expect(seen).toEqual(['Bearer user-a'])
    expect(refresher).not.toHaveBeenCalled()
  })

  it('does not refresh for unauthenticated calls (login, refresh itself)', async () => {
    server.use(http.post('*/api/v1/auth/login', unauthorized))
    const refresher = vi.fn(() => Promise.resolve('x'))
    setRefresher(refresher)
    await expect(
      request('/auth/login', { method: 'POST', body: {}, schema, auth: false, baseUrl: BASE }),
    ).rejects.toThrow()
    expect(refresher).not.toHaveBeenCalled()
  })
})

describe('refreshAccessToken', () => {
  it('is null without a registered refresher', async () => {
    await expect(refreshAccessToken()).resolves.toBeNull()
  })
})

const session = {
  access_token: 'new',
  token_type: 'bearer',
  expires_in: 900,
  user: {
    id: '1'.repeat(24),
    username: 'ann',
    email: 'a@example.com',
    role: 'analyst',
    is_active: true,
    created_at: '2026-12-01T00:00:00Z',
    last_login_at: null,
  },
}

describe('refreshSession / logout', () => {
  it('sends the CSRF header and no bearer token, and returns the new session', async () => {
    let headers: Headers | undefined
    server.use(
      http.post('*/api/v1/auth/refresh', ({ request: r }) => {
        headers = r.headers
        return HttpResponse.json(session)
      }),
    )
    setAccessToken('old')
    const result = await refreshSession()
    expect(result?.access_token).toBe('new')
    expect(headers?.get('x-requested-with')).toBe('soc-lite')
    expect(headers?.get('authorization')).toBeNull()
  })

  it.each([401, 403])('is null on %i (no usable session)', async (status) => {
    server.use(http.post('*/api/v1/auth/refresh', () => new HttpResponse(null, { status })))
    await expect(refreshSession()).resolves.toBeNull()
  })

  it('retries a 409 (another tab is rotating) and succeeds with the new cookie', async () => {
    let n = 0
    server.use(
      http.post('*/api/v1/auth/refresh', () =>
        ++n === 1 ? new HttpResponse(null, { status: 409 }) : HttpResponse.json(session),
      ),
    )
    await expect(refreshSession(undefined, 1)).resolves.toMatchObject({ access_token: 'new' })
    expect(n).toBe(2)
  })

  it('gives up after repeated conflicts as "unavailable", not as "signed out"', async () => {
    let n = 0
    server.use(
      http.post('*/api/v1/auth/refresh', () => {
        n++
        return new HttpResponse(null, { status: 409 })
      }),
    )
    await expect(refreshSession(undefined, 1)).rejects.toBeInstanceOf(RefreshUnavailableError)
    expect(n).toBe(3) // bounded
  })

  it.each([
    ['a server error', () => new HttpResponse(null, { status: 503 })],
    ['rate limiting', () => new HttpResponse(null, { status: 429 })],
    ['a network failure', () => HttpResponse.error()],
    ['an unreadable success body', () => HttpResponse.json({ nonsense: true })],
  ])('treats %s as unavailable after exactly 3 bounded attempts', async (_name, reply) => {
    let n = 0
    server.use(
      http.post('*/api/v1/auth/refresh', () => {
        n++
        return reply()
      }),
    )
    await expect(refreshSession(undefined, 1)).rejects.toBeInstanceOf(RefreshUnavailableError)
    expect(n).toBe(3)
  })

  it('recovers when a transient failure clears within the bounded attempts', async () => {
    let n = 0
    server.use(
      http.post('*/api/v1/auth/refresh', () =>
        ++n < 3 ? HttpResponse.error() : HttpResponse.json(session),
      ),
    )
    await expect(refreshSession(undefined, 1)).resolves.toMatchObject({ access_token: 'new' })
    expect(n).toBe(3)
  })

  it.each([400, 401, 403, 404])(
    'treats a definite %i as "no session" without retrying',
    async (status) => {
      let n = 0
      server.use(
        http.post('*/api/v1/auth/refresh', () => {
          n++
          return new HttpResponse(null, { status })
        }),
      )
      await expect(refreshSession(undefined, 1)).resolves.toBeNull()
      expect(n).toBe(1)
    },
  )

  it('logout posts with the CSRF header, accepts 204, and swallows failures', async () => {
    let header: string | null = null
    server.use(
      http.post('*/api/v1/auth/logout', ({ request: r }) => {
        header = r.headers.get('x-requested-with')
        return new HttpResponse(null, { status: 204 })
      }),
    )
    await expect(logout()).resolves.toBeUndefined()
    expect(header).toBe('soc-lite')
    server.use(http.post('*/api/v1/auth/logout', () => HttpResponse.error()))
    await expect(logout()).resolves.toBeUndefined()
  })
})
