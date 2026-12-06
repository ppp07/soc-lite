import { z } from 'zod'

import { isoDateTime, page } from './common'

/**
 * LIVE contract for GET /audit (backend `AuditRecordOut`, an explicit allow-list of fields).
 * Checked against the backend's recorded response by `audit.contract.test.ts`.
 *
 * Everything here describes what people and systems did; `details` is re-sanitised by the server at
 * read time and again masked by the page (`features/audit/details.ts`). Every string is shown as text.
 */
export const AUDIT_OUTCOMES = ['success', 'failure', 'denied'] as const
export const auditOutcomeSchema = z.enum(AUDIT_OUTCOMES)

export const auditRecordSchema = z.object({
  id: z.string(),
  ts: isoDateTime,
  actor_id: z.string(),
  actor_role: z.string().nullable().optional(),
  action: z.string(),
  // Not an enum: a record written under a value this build does not know must still render.
  outcome: z.string(),
  target_type: z.string().nullable().optional(),
  target_id: z.string().nullable().optional(),
  ip: z.string().nullable().optional(),
  request_id: z.string().nullable().optional(),
  details: z.record(z.string(), z.unknown()),
})
export type AuditRecord = z.infer<typeof auditRecordSchema>
export const auditPageSchema = page(auditRecordSchema)
