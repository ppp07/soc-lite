import { describe, expect, it, vi } from 'vitest'

import {
  MAX_CONSECUTIVE_FAILURES,
  SseParser,
  backoffDelay,
  runStream,
  type StreamState,
} from './stream'

const enc = new TextEncoder()
const frame = (event: string, data: object) => `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`

/** A fetch whose successive calls play back the given scripts. */
function scripted(...plays: (Response | Error)[]) {
  const calls: { token: string | null }[] = []
  const impl = vi.fn((_url: unknown, init?: RequestInit) => {
    const headers = new Headers(init?.headers)
    calls.push({ token: headers.get('authorization') })
    const next = plays.shift()
    if (next === undefined) return Promise.reject(new Error('no more scripted responses'))
    return next instanceof Error ? Promise.reject(next) : Promise.resolve(next)
  })
  return { impl: impl as unknown as typeof fetch, calls }
}

const sse = (...chunks: string[]) =>
  new Response(
    new ReadableStream({
      start(controller) {
        for (const c of chunks) controller.enqueue(enc.encode(c))
        controller.close()
      },
    }),
    { status: 200, headers: { 'Content-Type': 'text/event-stream' } },
  )

const instantSleep = () => Promise.resolve()

describe('SseParser', () => {
  it('parses events and ignores keep-alive comments', () => {
    const p = new SseParser()
    expect(p.push(': keepalive\n\n')).toEqual([])
    expect(p.push(frame('invalidate', { topics: ['alerts'] }))).toEqual([
      { event: 'invalidate', data: '{"topics":["alerts"]}' },
    ])
  })

  it('reassembles frames split across chunks, and handles CRLF', () => {
    const p = new SseParser()
    expect(p.push('event: inval')).toEqual([])
    expect(p.push('idate\r\ndata: {"a":1}\r')).toEqual([])
    expect(p.push('\n\r\nevent: ready\ndata: {}\n\n')).toEqual([
      { event: 'invalidate', data: '{"a":1}' },
      { event: 'ready', data: '{}' },
    ])
  })
})

describe('backoffDelay', () => {
  it('grows exponentially, is capped, and is jittered by ±20%', () => {
    expect(backoffDelay(0, () => 0.5)).toBe(1000)
    expect(backoffDelay(2, () => 0.5)).toBe(4000)
    expect(backoffDelay(20, () => 0.5)).toBe(30_000)
    expect(backoffDelay(0, () => 0)).toBe(800)
    expect(backoffDelay(0, () => 1)).toBe(1200)
  })
})

function harness(fetchImpl: typeof fetch, over: Partial<Parameters<typeof runStream>[0]> = {}) {
  const controller = new AbortController()
  const states: StreamState[] = []
  const invalidations: { topics: readonly string[]; reason: string }[] = []
  let token: string | null = 'tok-1'
  const options = {
    url: '/api/v1/stream',
    getToken: () => token,
    refresh: vi.fn(() => Promise.resolve<string | null>('tok-2')),
    onInvalidate: (topics: readonly string[], reason: 'event' | 'resync') =>
      invalidations.push({ topics, reason }),
    onState: (s: StreamState) => states.push(s),
    signal: controller.signal,
    fetchImpl,
    sleep: instantSleep,
    random: () => 0.5,
    ...over,
  }
  return { options, states, invalidations, controller, setToken: (t: string | null) => (token = t) }
}

describe('runStream', () => {
  it('sends the bearer token in a header (never in the URL) and reports invalidations', async () => {
    const { impl, calls } = scripted(
      sse(frame('ready', {}), frame('invalidate', { topics: ['alerts', 'dashboard'] })),
    )
    const h = harness(impl, {
      getToken: vi.fn().mockReturnValueOnce('tok-1').mockReturnValue(null),
    })
    await runStream(h.options)
    expect(calls[0]?.token).toBe('Bearer tok-1')
    expect(vi.mocked(impl).mock.calls[0]?.[0]).toBe('/api/v1/stream')
    expect(h.invalidations).toEqual([{ topics: ['alerts', 'dashboard'], reason: 'event' }])
    expect(h.states).toContain('live')
    expect(h.states.at(-1)).toBe('stopped')
  })

  it('ignores malformed or unknown frames', async () => {
    const { impl } = scripted(
      sse(
        frame('ready', {}),
        'event: invalidate\ndata: not json\n\n',
        frame('invalidate', { x: 1 }),
      ),
    )
    const h = harness(impl, { getToken: vi.fn().mockReturnValueOnce('t').mockReturnValue(null) })
    await runStream(h.options)
    expect(h.invalidations).toEqual([])
  })

  it('on reauth, refreshes the token and reconnects at once, then resyncs', async () => {
    const { impl, calls } = scripted(
      sse(frame('ready', {}), frame('reauth', { reason: 'token_expired' })),
      sse(frame('ready', {})),
    )
    let current = 'tok-1'
    const refresh = vi.fn(() => {
      current = 'tok-2'
      return Promise.resolve<string | null>('tok-2')
    })
    const sleeps: number[] = []
    const h = harness(impl, {
      getToken: () => current,
      refresh,
      sleep: (ms) => {
        sleeps.push(ms)
        return Promise.resolve()
      },
    })
    // Stop after the second connection has delivered its "ready".
    const stop = h.options.onInvalidate
    h.options.onInvalidate = (topics, reason) => {
      stop(topics, reason)
      if (reason === 'resync') h.controller.abort()
    }
    await runStream(h.options)
    expect(refresh).toHaveBeenCalledOnce()
    expect(calls.map((c) => c.token)).toEqual(['Bearer tok-1', 'Bearer tok-2'])
    expect(sleeps).toEqual([]) // no backoff for a planned re-auth
    expect(h.invalidations).toEqual([{ topics: [], reason: 'resync' }])
  })

  it('backs off after failures and gives up quietly once the session is over', async () => {
    const { impl } = scripted(new Error('offline'), new Response(null, { status: 503 }), sse())
    const sleeps: number[] = []
    let calls = 0
    const h = harness(impl, {
      getToken: () => (++calls > 3 ? null : 'tok'),
      sleep: (ms) => {
        sleeps.push(ms)
        return Promise.resolve()
      },
    })
    await runStream(h.options)
    expect(sleeps).toEqual([1000, 2000, 4000])
    expect(h.states.at(-1)).toBe('stopped')
  })

  it('gives up after a bounded number of consecutive failures (no endless loop)', async () => {
    const impl = vi.fn(() => Promise.reject(new Error('offline'))) as unknown as typeof fetch
    const h = harness(impl)
    await runStream(h.options)
    expect(vi.mocked(impl)).toHaveBeenCalledTimes(MAX_CONSECUTIVE_FAILURES + 1)
    expect(h.states.at(-1)).toBe('stopped')
  })

  it('a successful connection resets the failure budget', async () => {
    const plays: (Response | Error)[] = [
      ...Array.from({ length: MAX_CONSECUTIVE_FAILURES - 1 }, () => new Error('offline')),
      sse(frame('ready', {})),
      ...Array.from({ length: MAX_CONSECUTIVE_FAILURES - 1 }, () => new Error('offline')),
      sse(frame('ready', {})),
    ]
    const { impl } = scripted(...plays)
    let connects = 0
    const h = harness(impl, { getToken: () => (connects++ >= plays.length ? null : 't') })
    await runStream(h.options)
    expect(vi.mocked(impl)).toHaveBeenCalledTimes(plays.length) // never hit the cap
  })

  it('stops (no retry loop) when a refreshed token is still rejected', async () => {
    const { impl } = scripted(
      new Response(null, { status: 401 }),
      new Response(null, { status: 401 }),
    )
    const h = harness(impl)
    await runStream(h.options)
    expect(vi.mocked(impl)).toHaveBeenCalledTimes(2)
    expect(h.states.at(-1)).toBe('stopped')
  })

  it('stops when the refresh says the session is over', async () => {
    const { impl } = scripted(new Response(null, { status: 401 }))
    const h = harness(impl, { refresh: () => Promise.resolve(null) })
    await runStream(h.options)
    expect(vi.mocked(impl)).toHaveBeenCalledOnce()
  })

  it('stops promptly when aborted and does not reconnect', async () => {
    const { impl } = scripted(sse(frame('ready', {})))
    const h = harness(impl)
    h.options.onState = (s) => {
      if (s === 'live') h.controller.abort()
    }
    await runStream(h.options)
    expect(vi.mocked(impl)).toHaveBeenCalledOnce()
  })

  it('does not even connect when there is no token', async () => {
    const { impl } = scripted()
    const h = harness(impl)
    h.setToken(null)
    await runStream(h.options)
    expect(vi.mocked(impl)).not.toHaveBeenCalled()
  })
})
