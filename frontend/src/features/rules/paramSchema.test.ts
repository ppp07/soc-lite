import { describe, expect, it } from 'vitest'

import { RULES, ruleByKey } from '../../test/ruleFixtures'
import { describeBounds, fieldsFromSchema, type ParamField } from './paramSchema'

const field = (key: string, name: string): ParamField => {
  const f = fieldsFromSchema(ruleByKey(key).params_schema).find((x) => x.name === name)
  if (!f) throw new Error(`${key}.${name} not found`)
  return f
}

describe('fieldsFromSchema, against the real rules', () => {
  it('understands every parameter of every rule the backend ships', () => {
    const unsupported = RULES.flatMap((r) =>
      fieldsFromSchema(r.params_schema)
        .filter((f) => f.kind === 'unsupported')
        .map((f) => `${r.key}.${f.name}`),
    )
    expect(unsupported).toEqual([])
  })

  it('has one field per schema property, in schema order, covering all current params', () => {
    for (const rule of RULES) {
      const names = fieldsFromSchema(rule.params_schema).map((f) => f.name)
      expect(names).toEqual(Object.keys(rule.params_schema['properties'] as object))
      expect(names.sort()).toEqual(Object.keys(rule.params).sort())
    }
  })

  it('takes integer bounds from the schema', () => {
    expect(field('web.not_found_scan', 'min_distinct_paths')).toMatchObject({
      kind: 'integer',
      bounds: { min: 2, max: 10000 },
    })
    expect(field('web.not_found_scan', 'window_seconds')).toMatchObject({
      kind: 'integer',
      bounds: { min: 10, max: 86400 },
    })
    expect(field('auth.slow_brute_force', 'horizon_seconds')).toMatchObject({
      bounds: { min: 3600, max: 604800 },
    })
  })

  it('reads number, exclusive and inclusive bounds', () => {
    expect(field('auth.slow_brute_force', 'min_failure_share')).toMatchObject({
      kind: 'number',
      bounds: { min: 0, max: 1 },
    })
    expect(field('auth.slow_brute_force', 'max_burst_share')).toMatchObject({
      kind: 'number',
      bounds: { exclusiveMin: 0, max: 1 },
    })
  })

  it('reads booleans, enums and lists with their limits', () => {
    expect(field('auth.success_after_failures', 'require_same_username').kind).toBe('boolean')
    const level = field('events.high_volume', 'min_event_severity')
    expect(level).toMatchObject({
      kind: 'enum',
      options: ['info', 'low', 'medium', 'high', 'critical'],
    })
    expect(field('web.suspicious_requests', 'families')).toMatchObject({
      kind: 'enumList',
      options: ['traversal', 'sensitive_file', 'probe_path', 'scanner_agent'],
      minItems: 1,
      maxItems: 4,
    })
  })

  it('reads the severity tiers with their columns and limits', () => {
    expect(field('web.not_found_scan', 'severity')).toMatchObject({
      kind: 'tiers',
      tiers: {
        countName: 'min_count',
        count: { min: 1, max: 1000000 },
        levelName: 'severity',
        minRows: 1,
        maxRows: 6,
      },
    })
  })

  it('follows a limit that changed in the schema: nothing is built in', () => {
    const schema = structuredClone(ruleByKey('web.not_found_scan').params_schema)
    const props = schema['properties'] as Record<string, Record<string, unknown>>
    props['min_distinct_paths'] = { type: 'integer', minimum: 7, maximum: 9 }
    expect(fieldsFromSchema(schema).find((f) => f.name === 'min_distinct_paths')).toMatchObject({
      bounds: { min: 7, max: 9 },
    })
  })
})

describe('fieldsFromSchema, unknown shapes', () => {
  const kinds = (schema: object) => fieldsFromSchema(schema as Record<string, unknown>)

  it('never guesses: an unfamiliar type is read-only', () => {
    const [a, b, c] = kinds({
      properties: {
        a: { type: 'object', properties: { x: { type: 'string' } } },
        b: { type: 'string' },
        c: { type: 'array', items: { type: 'string' } },
      },
    })
    expect([a?.kind, b?.kind, c?.kind]).toEqual(['unsupported', 'unsupported', 'unsupported'])
  })

  it('does not follow references outside its own definitions', () => {
    const [f] = kinds({ properties: { a: { $ref: 'https://example.com/schema.json' } } })
    expect(f?.kind).toBe('unsupported')
    const [g] = kinds({ properties: { a: { $ref: '#/$defs/Missing' } }, $defs: {} })
    expect(g?.kind).toBe('unsupported')
  })

  it('survives a reference cycle', () => {
    const [f] = kinds({
      properties: { a: { $ref: '#/$defs/A' } },
      $defs: { A: { $ref: '#/$defs/A' } },
    })
    expect(f?.kind).toBe('unsupported')
  })

  it('returns no fields for a schema without properties', () => {
    expect(kinds({})).toEqual([])
    expect(kinds({ properties: 5 })).toEqual([])
  })
})

describe('describeBounds', () => {
  it.each([
    [{ min: 10, max: 86400 }, '10 to 86,400'],
    [{ min: 0, max: 1 }, '0 to 1'],
    [{ exclusiveMin: 0, max: 1 }, 'above 0, up to 1'],
    [{ min: 2 }, 'at least 2'],
    [{ max: 9 }, 'at most 9'],
    [{}, null],
  ])('%j -> %s', (bounds, text) => {
    expect(describeBounds(bounds)).toBe(text)
  })
})
