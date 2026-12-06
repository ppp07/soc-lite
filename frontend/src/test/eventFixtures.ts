import { HttpResponse, http } from 'msw'

import type { EventDetail, EventItem } from '../api/schemas/events'
import { server } from './server'

/** 24-hex ids, like the backend's ObjectIds. */
export const eventId = (n: number): string => n.toString(16).padStart(24, '0')

export const makeEvent = (over: Partial<EventItem> = {}): EventItem => ({
  id: eventId(1),
  timestamp: '2026-11-01T10:00:05Z',
  ingested_at: '2026-11-01T10:00:07Z',
  category: 'web',
  action: 'http_request',
  outcome: 'failure',
  severity: 'low',
  description: 'GET /admin 404',
  source_ip: '203.0.113.10',
  destination_ip: null,
  source_app: 'nginx',
  metadata: { method: 'GET', path: '/admin', status_code: 404, host: 'shop.test' },
  ...over,
})

export const makeEventDetail = (over: Partial<EventDetail> = {}): EventDetail => ({
  ...makeEvent(),
  raw: '203.0.113.10 - - [01/Nov/2026:10:00:05 +0000] "GET /admin HTTP/1.1" 404 153',
  ...over,
})

export const eventPage = (items: EventItem[], next_cursor: string | null = null) => ({
  items,
  next_cursor,
})

/** Serve GET /events and record every query string; returns the recorded requests. */
export function serveEvents(
  respond: (params: URLSearchParams) => Response | object = () => eventPage([makeEvent()]),
): URLSearchParams[] {
  const seen: URLSearchParams[] = []
  server.use(
    http.get('*/api/v1/events', ({ request }) => {
      const params = new URL(request.url).searchParams
      seen.push(params)
      const out = respond(params)
      return out instanceof Response ? out : HttpResponse.json(out)
    }),
  )
  return seen
}

export function serveEventDetail(detail: EventDetail | null) {
  server.use(
    http.get('*/api/v1/events/:id', () =>
      detail === null
        ? HttpResponse.json(
            { type: 'about:blank', title: 'Not Found', status: 404 },
            { status: 404 },
          )
        : HttpResponse.json(detail),
    ),
  )
}
