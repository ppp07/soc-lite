import { z } from 'zod'

/**
 * PROVISIONAL CONTRACTS
 *
 * Some schemas in this folder (dashboard) are still the frontend's proposal, derived from
 * docs/api.md and docs/database-schema.md; events and rules follow the implemented API.
 * Field names are snake_case and timestamps are ISO-8601 UTC, per docs/api.md.
 */

export const isoDateTime = z.iso.datetime()

/**
 * Alert severities (four values; alerts are never `info`). Events have a separate five-value
 * schema that includes `info` (`events.ts`), so this one is deliberately not shared with them.
 */
export const severitySchema = z.enum(['critical', 'high', 'medium', 'low'])
export type AlertSeverity = z.infer<typeof severitySchema>

export const alertStatusSchema = z.enum([
  'new',
  'acknowledged',
  'in_progress',
  'resolved',
  'false_positive',
])

export const incidentStatusSchema = z.enum([
  'open',
  'investigating',
  'contained',
  'resolved',
  'closed',
])

export const mitreRefSchema = z.object({
  tactic_id: z.string(),
  tactic: z.string(),
  technique_id: z.string(),
  technique: z.string(),
  subtechnique_id: z.string().optional(),
})

/** Cursor pagination envelope (docs/api.md): `{items, next_cursor}`. */
export const page = <T extends z.ZodType>(item: T) =>
  z.object({ items: z.array(item), next_cursor: z.string().nullable() })
