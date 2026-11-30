import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { z } from 'zod'

import { server } from '../test/server'
import { buildUrl, request } from './http'
import { getAccessToken, setAccessToken, setUnauthorizedHandler } from './session'

const schema = z.object({ ok: z.boolean() })
const BASE = '/api/v1'

afterEach(() => {
  setAccessToken(null)
  setUnauthorizedHandler(null)
})

describe('request: authentication and bodies', () => {
  it('sends the bearer token when one is held, and none when auth is off', async () => {
    const seen: (string | null)[] = []
    server.use(
      http.get('*/api/v1/thing', ({ request: r }) => {
        seen.push(r.headers.get('authorization'))
        return HttpResponse.json({ ok: true })
      }),
    )
    await request('/thing', { schema, baseUrl: BASE })
    setAccessToken('abc')
    await request('/thing', { schema, baseUrl: BASE })
    await request('/thing', { schema, baseUrl: BASE, auth: false })
    expect(seen).toEqual([null, 'Bearer abc', null])
  })

  it('sends JSON bodies with the right method and content type', async () => {
    let received: { method: string; type: string | null; body: unknown } | undefined
    server.use(
      http.post('*/api/v1/thing', async ({ request: r }) => {
        received = { method: r.method, type: r.headers.get('content-type'), body: await r.json() }
        return HttpResponse.json({ ok: true })
      }),
    )
    await request('/thing', { schema, baseUrl: BASE, method: 'POST', body: { a: 1 } })
    expect(received).toEqual({ method: 'POST', type: 'application/json', body: { a: 1 } })
  })

  it('treats a 401 on an authenticated call as an expired session', async () => {
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    setAccessToken('stale')
    server.use(http.get('*/api/v1/thing', () => HttpResponse.json({ title: 'x' }, { status: 401 })))
    await expect(request('/thing', { schema, baseUrl: BASE })).rejects.toThrow()
    expect(handler).toHaveBeenCalledOnce()
  })

  it('ignores a late 401 for an old session once a different user has signed in', async () => {
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    setAccessToken('token-of-user-a')
    let release: () => void = () => undefined
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    server.use(
      http.get('*/api/v1/slow', async () => {
        await gate
        return HttpResponse.json({ title: 'x' }, { status: 401 })
      }),
    )
    const pending = request('/slow', { schema, baseUrl: BASE }).catch((e: unknown) => e)
    // User A signs out and user B signs in while A's request is still in flight.
    setAccessToken('token-of-user-b')
    release()
    await pending
    expect(handler).not.toHaveBeenCalled()
    expect(getAccessToken()).toBe('token-of-user-b')
  })

  it('still ends the session when the rejected token is the current one', async () => {
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    setAccessToken('current')
    server.use(http.get('*/api/v1/thing', () => HttpResponse.json({ title: 'x' }, { status: 401 })))
    await request('/thing', { schema, baseUrl: BASE }).catch(() => undefined)
    expect(handler).toHaveBeenCalledOnce()
    expect(getAccessToken()).toBeNull()
  })

  it('does not treat a failed sign-in (no token sent) as an expired session', async () => {
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    server.use(
      http.post('*/api/v1/thing', () => HttpResponse.json({ title: 'x' }, { status: 401 })),
    )
    await expect(
      request('/thing', { schema, baseUrl: BASE, method: 'POST', body: {}, auth: false }),
    ).rejects.toThrow()
    expect(handler).not.toHaveBeenCalled()
  })

  it('repeats array query values and never puts the token in the URL', () => {
    setAccessToken('secret-token')
    const url = buildUrl('/alerts', BASE, { status: ['new', 'resolved'], limit: 5 })
    expect(url.searchParams.getAll('status')).toEqual(['new', 'resolved'])
    expect(url.toString()).not.toContain('secret-token')
  })
})
