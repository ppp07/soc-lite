import { z } from 'zod'

import { isoDateTime, page } from './common'

/**
 * LIVE contract for GET /events and GET /events/{id} (backend `EventOut` / `EventDetail`).
 *
 * Events have their own severity vocabulary: `info` is a normal value here (successful requests,
 * agent start-ups), unlike the four-value `severitySchema` the provisional dashboard schemas use.
 * The field names and types are checked against the real backend responses by
 * `events.contract.test.ts`, which reads `backend/tests/contract_shapes/operator_pages.json`.
 *
 * Everything in an event is attacker-influenced log content: these schemas validate shape only,
 * and the UI renders every string as text.
 */
export const EVENT_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const
export const eventSeveritySchema = z.enum(EVENT_SEVERITIES)
export type EventSeverity = z.infer<typeof eventSeveritySchema>

export const EVENT_CATEGORIES = [
  'authentication',
  'network',
  'web',
  'process',
  'file',
  'system',
  'other',
] as const
export const eventCategorySchema = z.enum(EVENT_CATEGORIES)

export const eventOutcomeSchema = z.enum(['success', 'failure', 'unknown'])
export type EventOutcome = z.infer<typeof eventOutcomeSchema>

export const eventSchema = z.object({
  id: z.string(),
  timestamp: isoDateTime,
  ingested_at: isoDateTime,
  category: eventCategorySchema,
  action: z.string(),
  outcome: eventOutcomeSchema,
  severity: eventSeveritySchema,
  description: z.string(),
  source_ip: z.string(),
  destination_ip: z.string().nullable(),
  source_app: z.string(),
  /** Free-form, bounded by the backend; keys and values are untrusted. */
  metadata: z.record(z.string(), z.unknown()),
})

/** The detail view adds the original log line, when one was stored. */
export const eventDetailSchema = eventSchema.extend({ raw: z.string().nullable() })

export const eventPageSchema = page(eventSchema)

export type EventItem = z.infer<typeof eventSchema>
export type EventDetail = z.infer<typeof eventDetailSchema>
export type EventPage = z.infer<typeof eventPageSchema>
