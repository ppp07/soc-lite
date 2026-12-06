import { request } from './http'
import { auditPageSchema } from './schemas/audit'

/** Query parameters of GET /audit that the Audit page uses (all optional). Read-only: GET only. */
export interface AuditQuery {
  from?: string | undefined
  to?: string | undefined
  actor_id?: string | undefined
  action?: string | undefined
  outcome?: string | undefined
  target_type?: string | undefined
  target_id?: string | undefined
  ip?: string | undefined
  request_id?: string | undefined
  cursor?: string | undefined
  limit: number
}

export const listAudit = (query: AuditQuery, signal?: AbortSignal) =>
  request('/audit', { schema: auditPageSchema, query: { ...query }, signal })
