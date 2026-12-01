import { z } from 'zod'

/**
 * Client for the server's invalidation stream (GET /stream, Server-Sent Events).
 *
 * `fetch` is used instead of `EventSource` because EventSource cannot send an Authorization
 * header, and a token must never travel in a URL. The stream carries hints only ("alerts
 * changed"); the data itself is always refetched through the normal authenticated API.
 */

export type StreamState = 'connecting' | 'live' | 'reconnecting' | 'stopped'

export interface SseMessage {
  event: string
  data: string
}

/** Incremental text/event-stream parser: tolerant of frames split across network chunks. */
export class SseParser {
  private buffer = ''

  push(chunk: string): SseMessage[] {
    this.buffer += chunk.replace(/\r\n?/g, '\n')
    const messages: SseMessage[] = []
    let end = this.buffer.indexOf('\n\n')
    while (end !== -1) {
      const block = this.buffer.slice(0, end)
      this.buffer = this.buffer.slice(end + 2)
      let event = 'message'
      const data: string[] = []
      for (const line of block.split('\n')) {
        if (line === '' || line.startsWith(':')) continue // keep-alive comment
        const colon = line.indexOf(':')
        const field = colon === -1 ? line : line.slice(0, colon)
        const value = colon === -1 ? '' : line.slice(colon + 1).replace(/^ /, '')
        if (field === 'event') event = value
        else if (field === 'data') data.push(value)
      }
      if (data.length > 0 || event !== 'message') messages.push({ event, data: data.join('\n') })
      end = this.buffer.indexOf('\n\n')
    }
    return messages
  }
}

const invalidateSchema = z.object({ topics: z.array(z.string()) })

export interface StreamOptions {
  url: string
  getToken: () => string | null
  /** Renew the access token; null means the session is over. */
  refresh: () => Promise<string | null>
  /** `topics` is empty after a reconnect: things may have changed while we were away. */
  onInvalidate: (topics: readonly string[], reason: 'event' | 'resync') => void
  onState: (state: StreamState) => void
  signal: AbortSignal
  /** Overridable for tests. */
  fetchImpl?: typeof fetch
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>
  random?: () => number
}

/** Consecutive failed connection attempts before giving up (about 5 minutes of backoff). */
export const MAX_CONSECUTIVE_FAILURES = 12
const BASE_DELAY_MS = 1_000
const MAX_DELAY_MS = 30_000

export const backoffDelay = (attempt: number, random: () => number): number => {
  const ceiling = Math.min(MAX_DELAY_MS, BASE_DELAY_MS * 2 ** attempt)
  return Math.round(ceiling * (0.8 + 0.4 * random())) // ±20 % jitter, so clients don't stampede
}

const defaultSleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve) => {
    const timer = setTimeout(done, ms)
    function done() {
      clearTimeout(timer)
      signal.removeEventListener('abort', done)
      resolve()
    }
    signal.addEventListener('abort', done, { once: true })
  })

type Outcome = 'reauth' | 'ended' | 'unauthorized' | 'failed'

/** Runs until `signal` aborts or the session ends. Never throws; failures become retries. */
export async function runStream(options: StreamOptions): Promise<void> {
  const { signal, onState, onInvalidate } = options
  const doFetch = options.fetchImpl ?? fetch
  const sleep = options.sleep ?? defaultSleep
  const random = options.random ?? Math.random
  let attempt = 0
  let everConnected = false
  let consecutiveUnauthorized = 0

  const connectOnce = async (token: string): Promise<Outcome> => {
    let response: Response
    try {
      response = await doFetch(options.url, {
        headers: { Accept: 'text/event-stream', Authorization: `Bearer ${token}` },
        credentials: 'same-origin',
        cache: 'no-store',
        signal,
      })
    } catch {
      return 'failed'
    }
    if (response.status === 401) return 'unauthorized'
    if (!response.ok || response.body === null) return 'failed'

    const parser = new SseParser()
    const decoder = new TextDecoder()
    const reader = response.body.getReader()
    try {
      for (;;) {
        const { done, value } = await reader.read()
        if (done) return 'ended'
        for (const message of parser.push(decoder.decode(value, { stream: true }))) {
          if (message.event === 'ready') {
            attempt = 0
            consecutiveUnauthorized = 0
            onState('live')
            // After any gap (not the first connect) changes may have been missed.
            if (everConnected) onInvalidate([], 'resync')
            everConnected = true
          } else if (message.event === 'invalidate') {
            const parsed = invalidateSchema.safeParse(safeJson(message.data))
            if (parsed.success) onInvalidate(parsed.data.topics, 'event')
          } else if (message.event === 'reauth') {
            return 'reauth'
          }
        }
      }
    } catch {
      return 'failed'
    } finally {
      reader.cancel().catch(() => undefined)
    }
  }

  while (!signal.aborted) {
    const token = options.getToken()
    if (token === null) break
    onState(everConnected ? 'reconnecting' : 'connecting')
    const outcome = await connectOnce(token)
    if (signal.aborted) break

    if (outcome === 'unauthorized' || outcome === 'reauth') {
      if (outcome === 'unauthorized' && ++consecutiveUnauthorized > 1) break
      const fresh = await options.refresh().catch(() => undefined)
      if (fresh === null) break // the session is over: stop quietly
      if (fresh !== undefined) continue // reconnect straight away with the new token
    }
    if (attempt >= MAX_CONSECUTIVE_FAILURES) break // stop; the app restarts us when it is back online
    onState('reconnecting')
    await sleep(backoffDelay(attempt++, random), signal)
  }
  onState('stopped')
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}
