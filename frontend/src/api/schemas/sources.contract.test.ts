// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'

import {
  apiKeyCreatedSchema,
  apiKeyPublicSchema,
  sourceDetailSchema,
  sourceSchema,
} from './sources'
import { userSchema } from './users'

/** Field names must match the backend's recorded real responses (see events.contract.test.ts). */
const shapes = JSON.parse(
  readFileSync(
    fileURLToPath(
      new URL('../../../../backend/tests/contract_shapes/operator_pages.json', import.meta.url),
    ),
    'utf8',
  ),
) as Record<string, Record<string, unknown>>

const keys = (shape: Record<string, unknown> | undefined): string[] =>
  Object.keys(shape ?? {}).sort()
const first = (key: string): Record<string, unknown> =>
  (shapes[key]?.['items'] as Record<string, unknown>[])[0] ?? {}

describe('sources, keys and users against the backend', () => {
  it('GET /sources', () => {
    expect(Object.keys(sourceSchema.shape).sort()).toEqual(keys(first('GET /sources')))
  })
  it('GET /sources/{id} (adds keys)', () => {
    expect(Object.keys(sourceDetailSchema.shape).sort()).toEqual(keys(shapes['GET /sources/{id}']))
  })
  it('an API key as listed', () => {
    expect(Object.keys(apiKeyPublicSchema.shape).sort()).toEqual(keys(first('GET /api-keys')))
  })
  it('the key a source issues (adds api_key, the one secret)', () => {
    expect(Object.keys(apiKeyCreatedSchema.shape).sort()).toEqual(
      keys(shapes['POST /sources/{id}/keys']),
    )
  })
  it('GET /users', () => {
    expect(Object.keys(userSchema.shape).sort()).toEqual(keys(first('GET /users')))
  })
  it('only the creation response has api_key', () => {
    expect(Object.keys(apiKeyPublicSchema.shape)).not.toContain('api_key')
    expect(Object.keys(sourceDetailSchema.shape)).not.toContain('api_key')
  })
})
