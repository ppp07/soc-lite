import { z } from 'zod'

import { incidentStatusSchema, isoDateTime, page } from './common'
import { liveSeveritySchema, userRefSchema } from './workflow'

/**
 * LIVE contracts for simulated incident response (backend module `response`, ADR-0019).
 * Every result is a simulation: `simulated` is the literal `true` and `real_world_effect` the
 * literal `"none"`, so a response that claims otherwise fails validation instead of rendering.
 */

export const actionTypeSchema = z.enum([
  'block_ip',
  'disable_account',
  'isolate_endpoint',
  'collect_evidence',
  'notify_analyst',
])
export type ActionType = z.infer<typeof actionTypeSchema>

export const executionStatusSchema = z.enum([
  'pending_approval',
  'approved',
  'rejected',
  'running',
  'completed',
  'partially_completed',
  'failed',
  'cancelled',
])
export type ExecutionStatus = z.infer<typeof executionStatusSchema>

export const stepStatusSchema = z.enum([
  'pending',
  'running',
  'completed',
  'failed',
  'skipped',
  'cancelled',
])
export type StepStatus = z.infer<typeof stepStatusSchema>

export const conditionSchema = z.object({
  type: z.enum(['has_ips', 'has_users', 'severity_at_least']),
  value: liveSeveritySchema.nullish(),
})
export type StepCondition = z.infer<typeof conditionSchema>

export const stepDefSchema = z.object({
  id: z.string(),
  action: actionTypeSchema,
  params: z.record(z.string(), z.unknown()),
  depends_on: z.array(z.string()),
  condition: conditionSchema.nullish(),
})
export type StepDef = z.infer<typeof stepDefSchema>

export const incidentWorkStatusSchema = incidentStatusSchema

export const playbookSchema = z.object({
  id: z.string(),
  name: z.string(),
  description: z.string(),
  enabled: z.boolean(),
  severities: z.array(liveSeveritySchema),
  incident_statuses: z.array(incidentStatusSchema),
  requires_approval: z.boolean(),
  steps: z.array(stepDefSchema),
  version: z.number().int().positive(),
  definition_hash: z.string(),
  created_by: z.string(),
  created_at: isoDateTime,
  updated_by: z.string(),
  updated_at: isoDateTime,
})
export type Playbook = z.infer<typeof playbookSchema>
export const playbookListSchema = z.object({ items: z.array(playbookSchema) })

export const actionInfoSchema = z.object({
  type: actionTypeSchema,
  label: z.string(),
  description: z.string(),
  impactful: z.boolean(),
  simulated: z.literal(true),
  params_schema: z.record(z.string(), z.unknown()),
})
export type ActionInfo = z.infer<typeof actionInfoSchema>
export const actionListSchema = z.object({ items: z.array(actionInfoSchema), notice: z.string() })

export const stepSchema = z.object({
  id: z.string(),
  action: actionTypeSchema,
  label: z.string(),
  status: stepStatusSchema,
  depends_on: z.array(z.string()),
  condition: conditionSchema.nullish(),
  started_at: isoDateTime.nullish(),
  finished_at: isoDateTime.nullish(),
  skipped_reason: z.string().nullish(),
  error: z.string().nullish(),
  result: z.record(z.string(), z.unknown()).nullish(),
})
export type ExecutionStep = z.infer<typeof stepSchema>

export const executionSchema = z.object({
  id: z.string(),
  reference: z.string(),
  incident: z.object({ id: z.string(), reference: z.string() }),
  playbook: z.object({
    id: z.string(),
    name: z.string(),
    version: z.number().int(),
    definition_hash: z.string(),
  }),
  status: executionStatusSchema,
  requested_by: userRefSchema,
  requested_at: isoDateTime,
  note: z.string().nullish(),
  approval: z.object({
    required: z.boolean(),
    decision: z.enum(['approved', 'rejected']).nullish(),
    decided_by: userRefSchema.nullish(),
    decided_at: isoDateTime.nullish(),
    note: z.string().nullish(),
  }),
  started_at: isoDateTime.nullish(),
  finished_at: isoDateTime.nullish(),
  cancel_requested: z.boolean(),
  cancelled_by: userRefSchema.nullish(),
  steps: z.array(stepSchema),
  summary: z.object({
    total: z.number().int(),
    completed: z.number().int(),
    failed: z.number().int(),
    skipped: z.number().int(),
    cancelled: z.number().int(),
  }),
  simulated: z.literal(true),
  real_world_effect: z.literal('none'),
  notice: z.string(),
})
export type Execution = z.infer<typeof executionSchema>

export const executionDetailSchema = executionSchema.extend({
  playbook_snapshot: z.record(z.string(), z.unknown()),
})
export type ExecutionDetail = z.infer<typeof executionDetailSchema>
export const executionPageSchema = page(executionSchema)
