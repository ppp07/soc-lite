// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'

import {
  EVENT_CATEGORIES,
  EVENT_SEVERITIES,
  eventDetailSchema,
  eventPageSchema,
  eventSchema,
} from './events'

/**
 * The schemas are written from the backend's real response models. The backend's own test suite
 * records the field names and JSON types of live GET /events and GET /events/{id} responses in
 * `tests/contract_shapes/operator_pages.json`; this test reads that file, so if the backend adds,
 * removes or retypes a field, this fails until the schema is updated.
 */
const SNAPSHOT = fileURLToPath(
  new URL('../../../../backend/tests/contract_shapes/operator_pages.json', import.meta.url),
)
const shapes = JSON.parse(readFileSync(SNAPSHOT, 'utf8')) as Record<string, unknown>

type Shape = Record<string, string | string[]>
const listShape = shapes['GET /events'] as { items: [Shape]; next_cursor: string }
const detailShape = shapes['GET /events/{id}'] as Shape

const SAMPLES: Record<string, unknown> = {
  id: 'a'.repeat(24),
  timestamp: '2026-11-01T10:00:05Z',
  ingested_at: '2026-11-01T10:00:07.123456Z',
  category: 'web',
  action: 'http_request',
  outcome: 'failure',
  severity: 'info',
  description: 'GET / 200',
  source_ip: '203.0.113.10',
  destination_ip: null,
  source_app: 'nginx',
  metadata: { status_code: 200 },
  raw: null,
}

describe('event schemas follow the backend contract', () => {
  it('list items have exactly the fields the backend returns', () => {
    expect(Object.keys(eventSchema.shape).sort()).toEqual(Object.keys(listShape.items[0]).sort())
  })

  it('the detail has exactly the list fields plus raw', () => {
    expect(Object.keys(eventDetailSchema.shape).sort()).toEqual(Object.keys(detailShape).sort())
    expect(Object.keys(detailShape)).toContain('raw')
  })

  it('pages carry items and a nullable cursor, as the backend sends them', () => {
    expect(Object.keys(listShape).sort()).toEqual(['items', 'next_cursor'])
    expect(eventPageSchema.safeParse({ items: [SAMPLES], next_cursor: null }).success).toBe(true)
    expect(eventPageSchema.safeParse({ items: [], next_cursor: 'abc' }).success).toBe(true)
  })

  it('accepts a response built from the recorded shape, with every nullable field null', () => {
    const fixture = Object.fromEntries(
      Object.entries(detailShape).map(([key, type]) => {
        expect(SAMPLES).toHaveProperty(key) // a new backend field must get a sample here
        const nullable = String(type).split('|').includes('null')
        return [key, nullable && key !== 'metadata' ? null : SAMPLES[key]]
      }),
    )
    expect(eventDetailSchema.safeParse(fixture).success).toBe(true)
  })

  it('knows all five severities, including info, and all seven categories', () => {
    expect(EVENT_SEVERITIES).toEqual(['info', 'low', 'medium', 'high', 'critical'])
    for (const severity of EVENT_SEVERITIES) {
      expect(eventSchema.safeParse({ ...SAMPLES, severity }).success).toBe(true)
    }
    expect(EVENT_CATEGORIES).toHaveLength(7)
    for (const category of EVENT_CATEGORIES) {
      expect(eventSchema.safeParse({ ...SAMPLES, category }).success).toBe(true)
    }
  })

  it.each([
    ['an unknown severity', { severity: 'urgent' }],
    ['an unknown category', { category: 'cloud' }],
    ['an unknown outcome', { outcome: 'maybe' }],
    ['a timestamp without a zone', { timestamp: '2026-11-01T10:00:05' }],
    ['a non-string description', { description: 5 }],
    ['an array as metadata', { metadata: [] }],
    ['a missing source address', { source_ip: undefined }],
  ])('rejects %s', (_name, change) => {
    expect(eventSchema.safeParse({ ...SAMPLES, ...change }).success).toBe(false)
  })

  it('keeps a hostile description as a plain string (validation is shape only)', () => {
    const parsed = eventSchema.parse({ ...SAMPLES, description: '<img src=x onerror=alert(1)>' })
    expect(parsed.description).toBe('<img src=x onerror=alert(1)>')
  })
})
