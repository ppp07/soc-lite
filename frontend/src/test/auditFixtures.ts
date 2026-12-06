import { HttpResponse, http } from 'msw'

import type { AuditRecord } from '../api/schemas/audit'
import { server } from './server'

export const auditId = (n: number): string => n.toString(16).padStart(24, '0')

export const makeAudit = (over: Partial<AuditRecord> = {}): AuditRecord => ({
  id: auditId(1),
  ts: '2026-12-01T10:00:00Z',
  actor_id: 'system',
  actor_role: null,
  action: 'auth.login',
  outcome: 'success',
  target_type: null,
  target_id: null,
  ip: '203.0.113.9',
  request_id: 'req-0001',
  details: {},
  ...over,
})

export const auditPage = (items: AuditRecord[], next_cursor: string | null = null) => ({
  items,
  next_cursor,
})

/** Serve GET /audit, record every query string and return the recorded requests. */
export function serveAudit(
  respond: (params: URLSearchParams) => Response | object = () => auditPage([makeAudit()]),
): URLSearchParams[] {
  const seen: URLSearchParams[] = []
  server.use(
    http.get('*/api/v1/users', () => HttpResponse.json({ items: [] })),
    http.get('*/api/v1/audit', ({ request }) => {
      const params = new URL(request.url).searchParams
      seen.push(params)
      const out = respond(params)
      return out instanceof Response ? out : HttpResponse.json(out)
    }),
  )
  return seen
}
