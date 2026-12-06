import { z } from 'zod'

import { isoDateTime, mitreRefSchema } from './common'

/**
 * LIVE contract for GET /rules, GET /rules/{key} and PATCH /rules/{key} (backend `RuleOut`).
 * Field names and types are checked against the real API by `rules.contract.test.ts`.
 *
 * `params` and `default_params` are rule-specific objects; `params_schema` is the JSON Schema the
 * backend generates from the rule's own parameter model. The settings form is generated from it
 * (`features/rules/paramSchema.ts`), so no limit is copied into the frontend.
 */
export const ruleSchema = z.object({
  key: z.string(),
  name: z.string(),
  description: z.string(),
  enabled: z.boolean(),
  params: z.record(z.string(), z.unknown()),
  default_params: z.record(z.string(), z.unknown()),
  params_schema: z.record(z.string(), z.unknown()),
  lookback_seconds: z.number().int(),
  mitre: z.array(mitreRefSchema),
  mitre_unmapped_reason: z.string().nullable(),
  attack_version: z.string(),
  updated_at: isoDateTime.nullable(),
  updated_by: z.string().nullable(),
})
export type Rule = z.infer<typeof ruleSchema>

export const ruleListSchema = z.object({ items: z.array(ruleSchema) })
