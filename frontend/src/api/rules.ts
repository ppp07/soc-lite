import { request } from './http'
import { ruleListSchema, ruleSchema } from './schemas/rules'

export const listRules = (signal?: AbortSignal) =>
  request('/rules', { schema: ruleListSchema, signal })

/** Admin only. Send only what changes: the server merges `params` over the stored values. */
export interface RuleChange {
  enabled?: boolean
  params?: Record<string, unknown>
}

export const updateRule = (key: string, change: RuleChange) =>
  request(`/rules/${encodeURIComponent(key)}`, {
    method: 'PATCH',
    body: change,
    schema: ruleSchema,
  })
