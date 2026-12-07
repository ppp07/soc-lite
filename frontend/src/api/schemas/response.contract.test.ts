// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'

import {
  actionInfoSchema,
  actionListSchema,
  executionDetailSchema,
  executionSchema,
  playbookSchema,
  stepSchema,
} from './response'

/**
 * The backend records the field names of live simulated-response responses in
 * `tests/contract_shapes/response_playbooks.json`. A field added, removed or renamed there fails
 * here until the schemas follow.
 */
const SNAPSHOT = fileURLToPath(
  new URL('../../../../backend/tests/contract_shapes/response_playbooks.json', import.meta.url),
)
const shapes = JSON.parse(readFileSync(SNAPSHOT, 'utf8')) as Record<string, unknown>
type Shape = Record<string, unknown>
const keys = (o: object) => Object.keys(o).sort()
const detail = shapes['GET /response/executions/{id}'] as Shape & { steps: [Shape] }
const listItem = (shapes['GET /response/executions'] as { items: [Shape] }).items[0]
const playbook = shapes['GET /response/playbooks/{id}'] as Shape
const action = (shapes['GET /response/actions'] as { items: [Shape] }).items[0]

describe('simulated response contract', () => {
  it('the execution schemas cover exactly the fields the backend returns', () => {
    expect(keys(executionSchema.shape)).toEqual(keys(listItem))
    expect(keys(executionDetailSchema.shape)).toEqual(keys(detail))
    expect(keys(stepSchema.shape)).toEqual(keys(detail.steps[0]))
  })

  it('the playbook and action schemas match', () => {
    expect(keys(playbookSchema.shape)).toEqual(keys(playbook))
    expect(keys(actionInfoSchema.shape)).toEqual(keys(action))
    expect(keys(actionListSchema.shape)).toEqual(keys(shapes['GET /response/actions'] as object))
  })

  it('refuses a response that does not declare itself a simulation', () => {
    const base = {
      id: 'x',
      reference: 'RSP-000001',
      incident: { id: 'i', reference: 'INC-0001' },
      playbook: { id: 'p', name: 'n', version: 1, definition_hash: 'h' },
      status: 'completed',
      requested_by: { id: 'u', username: 'ann' },
      requested_at: '2026-12-07T10:00:00Z',
      approval: { required: false },
      cancel_requested: false,
      steps: [],
      summary: { total: 0, completed: 0, failed: 0, skipped: 0, cancelled: 0 },
      notice: 'n',
    }
    expect(
      executionSchema.safeParse({ ...base, simulated: true, real_world_effect: 'none' }).success,
    ).toBe(true)
    expect(
      executionSchema.safeParse({ ...base, simulated: false, real_world_effect: 'none' }).success,
    ).toBe(false)
    expect(
      executionSchema.safeParse({ ...base, simulated: true, real_world_effect: 'firewall' })
        .success,
    ).toBe(false)
  })
})
