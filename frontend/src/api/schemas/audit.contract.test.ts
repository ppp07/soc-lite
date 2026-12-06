// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'

import { auditRecordSchema } from './audit'

const shapes = JSON.parse(
  readFileSync(
    fileURLToPath(
      new URL('../../../../backend/tests/contract_shapes/operator_pages.json', import.meta.url),
    ),
    'utf8',
  ),
) as Record<string, Record<string, unknown>>

describe('audit schema vs the backend contract', () => {
  it('declares exactly the fields GET /audit returns', () => {
    const item = (shapes['GET /audit']?.['items'] as Record<string, unknown>[])[0] ?? {}
    expect(Object.keys(auditRecordSchema.shape).sort()).toEqual(Object.keys(item).sort())
  })
})
