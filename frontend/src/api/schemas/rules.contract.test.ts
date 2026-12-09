// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'

import { ruleListSchema, ruleSchema } from './rules'
import fixtures from '../../test/ruleFixtures.json'

const SNAPSHOT = fileURLToPath(
  new URL('../../../../backend/tests/contract_shapes/operator_pages.json', import.meta.url),
)
const shapes = JSON.parse(readFileSync(SNAPSHOT, 'utf8')) as Record<string, unknown>

type Shape = Record<string, unknown>
const listShape = shapes['GET /rules'] as { items: [Shape] }
const detailShape = shapes['GET /rules/{key}'] as Shape

describe('rule schemas against the backend', () => {
  it('lists exactly the fields GET /rules returns', () => {
    expect(Object.keys(ruleSchema.shape).sort()).toEqual(Object.keys(listShape.items[0]).sort())
  })

  it('lists exactly the fields GET /rules/{key} returns', () => {
    expect(Object.keys(ruleSchema.shape).sort()).toEqual(Object.keys(detailShape).sort())
  })

  it('accepts every rule as the backend serves it', () => {
    const parsed = ruleListSchema.parse(fixtures)
    expect(parsed.items).toHaveLength(22)
  })

  it('rejects a response that lost a field', () => {
    const { params_schema: _drop, ...rest } = ruleListSchema.parse(fixtures).items[0] as Record<
      string,
      unknown
    >
    void _drop
    expect(ruleSchema.safeParse(rest).success).toBe(false)
  })
})
