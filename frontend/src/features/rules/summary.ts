import type { Rule } from '../../api/schemas/rules'
import type { Severity } from '../../theme/severity'
import { SEVERITIES } from '../../theme/severity'
import { fieldsFromSchema } from './paramSchema'

const isSeverity = (v: unknown): v is Severity =>
  typeof v === 'string' && (SEVERITIES as readonly string[]).includes(v)

/**
 * The severities a rule can raise, lowest first: the levels of its tiers, or its single severity
 * setting. Read from the rule's own schema and values, not from its key.
 */
export function severitiesOf(rule: Rule): Severity[] {
  const found = new Set<Severity>()
  for (const field of fieldsFromSchema(rule.params_schema)) {
    const value = rule.params[field.name]
    if (field.kind === 'tiers') {
      const rows =
        typeof value === 'object' &&
        value !== null &&
        'tiers' in value &&
        Array.isArray(value.tiers)
          ? (value.tiers as unknown[])
          : []
      for (const row of rows) {
        const level = (row as Record<string, unknown> | null)?.[field.tiers.levelName]
        if (isSeverity(level)) found.add(level)
      }
    } else if (field.kind === 'enum' && field.name === 'severity' && isSeverity(value)) {
      found.add(value)
    }
  }
  const order = [...SEVERITIES].reverse() // info .. critical
  return order.filter((s) => found.has(s))
}
