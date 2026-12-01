import type { z } from 'zod'

import { apiConfig } from './config'
import { ApiError } from './errors'
import { problemSchema } from './problem'
import { getAccessToken, notifyUnauthorized, refreshAccessToken } from './session'

export const REQUEST_ID_HEADER = 'X-Request-ID'
export const DEFAULT_TIMEOUT_MS = 10_000

type QueryValue = string | number | boolean | undefined | readonly (string | number)[]
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

export interface RequestOptions<T> {
  method?: HttpMethod
  /** JSON body for POST/PUT/PATCH. */
  body?: unknown
  /** Send the bearer token (default). Login and the health check opt out. */
  auth?: boolean
  /** Extra request headers (never put credentials here; the bearer token is added for you). */
  headers?: Readonly<Record<string, string>>
  /** Every response is validated: the type of `T` is what the schema proves, not what we hope. */
  schema: z.ZodType<T>
  query?: Readonly<Record<string, QueryValue>>
  signal?: AbortSignal | undefined
  timeoutMs?: number
  baseUrl?: string
}

export function buildUrl(
  path: string,
  baseUrl: string,
  query?: Readonly<Record<string, QueryValue>>,
): URL {
  const joined = `${baseUrl}/${path.replace(/^\/+/, '')}`
  // Resolve against the page origin so relative bases ("/api/v1") also work outside a browser.
  const url = new URL(joined, globalThis.location?.href ?? 'http://localhost')
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value === undefined) continue
    // Repeated parameters (status=new&status=resolved) for multi-value filters.
    if (Array.isArray(value)) for (const v of value) url.searchParams.append(key, String(v))
    else url.searchParams.set(key, String(value))
  }
  return url
}

/**
 * Call the SOC-Lite API and validate the JSON response.
 *
 * Failures are always an {@link ApiError} with a stable `kind`, so callers and the retry policy
 * never need to inspect fetch internals. Response bodies are never logged. This is the single
 * place a bearer token is attached; a 401 for an authenticated call signs the user out.
 */
export async function request<T>(path: string, options: RequestOptions<T>): Promise<T> {
  const {
    method = 'GET',
    body: requestBody,
    auth = true,
    headers: extraHeaders,
    schema,
    query,
    signal,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    baseUrl = apiConfig.baseUrl,
  } = options
  const url = buildUrl(path, baseUrl, query)

  // One controller merges the caller's cancellation with our timeout. Built by hand (rather
  // than AbortSignal.any/timeout) so it behaves identically in every browser and test runtime.
  const controller = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, timeoutMs)
  const onCallerAbort = () => {
    controller.abort()
  }
  if (signal?.aborted) controller.abort()
  else signal?.addEventListener('abort', onCallerAbort, { once: true })

  const failure = (cause: unknown, requestId?: string): ApiError => {
    if (timedOut) return new ApiError('timeout', 'The request timed out', { cause, requestId })
    if (controller.signal.aborted)
      return new ApiError('aborted', 'The request was cancelled', { cause })
    return new ApiError('network', 'The request could not be completed', { cause, requestId })
  }

  const send = async (token: string | null): Promise<Response> => {
    try {
      return await fetch(url, {
        method,
        headers: {
          Accept: 'application/json',
          ...extraHeaders,
          ...(requestBody === undefined ? {} : { 'Content-Type': 'application/json' }),
          ...(token === null ? {} : { Authorization: `Bearer ${token}` }),
        },
        ...(requestBody === undefined ? {} : { body: JSON.stringify(requestBody) }),
        credentials: 'same-origin',
        signal: controller.signal,
      })
    } catch (cause) {
      throw failure(cause)
    }
  }

  try {
    let sentToken: string | null = auth ? getAccessToken() : null
    let response = await send(sentToken)

    // An expired access token is not the end of the session: continue it through the refresh
    // cookie and replay the request once. A 401 means the request was rejected before it did
    // anything, so replaying even a POST is safe. A second 401 ends the session.
    let refreshUnavailable = false
    if (response.status === 401 && sentToken !== null) {
      const rejected = sentToken
      // Only while the rejected token is still the session's: if someone else has signed in
      // meanwhile, this request belongs to the old session and must never be replayed with the
      // new user's credentials.
      let fresh: string | null = null
      if (getAccessToken() === rejected) {
        try {
          fresh = await refreshAccessToken()
        } catch {
          // A transient failure says nothing about the session, so it is NOT signed out: this
          // request fails, and the next one tries again.
          refreshUnavailable = true
        }
      }
      if (fresh !== null && fresh !== rejected) {
        sentToken = fresh
        response = await send(fresh)
        refreshUnavailable = false
      }
    }

    const headerRequestId = response.headers.get(REQUEST_ID_HEADER) ?? undefined

    if (response.status === 401 && sentToken !== null && !refreshUnavailable) {
      notifyUnauthorized(sentToken)
    }

    if (!response.ok) {
      let body: unknown
      try {
        body = await response.json()
      } catch {
        body = undefined
      }
      const problem = problemSchema.safeParse(body)
      if (problem.success) {
        throw new ApiError('problem', problem.data.title, {
          status: response.status,
          problem: problem.data,
          requestId: problem.data.request_id ?? headerRequestId,
        })
      }
      throw new ApiError('http', `HTTP ${response.status}`, {
        status: response.status,
        requestId: headerRequestId,
      })
    }

    let body: unknown
    if (response.status === 204) {
      body = undefined // no content: the schema decides whether that is acceptable
    } else {
      try {
        body = await response.json()
      } catch (cause) {
        if (timedOut || controller.signal.aborted) throw failure(cause, headerRequestId)
        throw new ApiError('parse', 'The response was not valid JSON', {
          status: response.status,
          requestId: headerRequestId,
          cause,
        })
      }
    }

    const parsed = schema.safeParse(body)
    if (!parsed.success) {
      throw new ApiError('parse', 'The response did not match the expected schema', {
        status: response.status,
        requestId: headerRequestId,
        cause: parsed.error,
      })
    }
    return parsed.data
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', onCallerAbort)
  }
}
