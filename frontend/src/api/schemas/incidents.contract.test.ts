// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'

import { alertCorrelationSchema, incidentDetailSchema, incidentSchema } from './workflow'

/**
 * The backend records the field names of live incident responses (list item, detail with
 * correlation reasons, correlation run) in `tests/contract_shapes/incident_grouping.json`. This
 * test reads it, so a field added, removed or renamed there fails here until the schemas follow.
 */
const SNAPSHOT = fileURLToPath(
  new URL('../../../../backend/tests/contract_shapes/incident_grouping.json', import.meta.url),
)
const shapes = JSON.parse(readFileSync(SNAPSHOT, 'utf8')) as Record<string, unknown>
type Shape = Record<string, unknown>
const listItem = (shapes['GET /incidents'] as { items: [Shape] }).items[0]
const detail = shapes['GET /incidents/{id}'] as Shape & { correlation: [Shape]; alerts: [Shape] }

const keys = (o: object) => Object.keys(o).sort()

describe('incident response contract', () => {
  it('the list item schema covers exactly the fields the backend returns', () => {
    expect(keys(incidentSchema.shape)).toEqual(keys(listItem))
  })

  it('the detail schema adds only alerts and correlation', () => {
    expect(keys(incidentDetailSchema.shape)).toEqual(keys(detail))
    expect(keys(alertCorrelationSchema.shape)).toEqual(keys(detail.correlation[0]))
  })

  it('every new field is optional or defaulted, so older responses still parse', () => {
    const parsed = incidentSchema.parse({
      id: 'x',
      reference: 'INC-0001',
      title: 't',
      description: '',
      severity: 'high',
      priority: 'p2',
      status: 'open',
      alert_count: 0,
      created_by: 'ann',
      created_at: '2026-12-07T10:00:00Z',
      updated_at: '2026-12-07T10:00:00Z',
    })
    expect(parsed.origin).toBe('manual')
    expect(parsed.entities).toEqual({ ips: [], users: [] })
  })
})
