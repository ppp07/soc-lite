import type { z } from 'zod'

import { request } from './http'
import {
  actionListSchema,
  executionDetailSchema,
  executionPageSchema,
  playbookListSchema,
  playbookSchema,
  type ExecutionStatus,
  type StepDef,
} from './schemas/response'

export interface PlaybookBody {
  name: string
  description: string
  enabled: boolean
  severities: string[]
  incident_statuses: string[]
  requires_approval: boolean
  steps: Pick<StepDef, 'id' | 'action' | 'params' | 'depends_on' | 'condition'>[]
}

export interface ExecutionParams {
  incidentId?: string | undefined
  playbookId?: string | undefined
  status: readonly ExecutionStatus[]
  cursor?: string | undefined
  limit: number
}

const send = <T>(
  path: string,
  schema: z.ZodType<T>,
  body: unknown,
  method: 'POST' | 'PATCH' = 'POST',
) => request(path, { method, body, schema })

export const listActions = (signal?: AbortSignal) =>
  request('/response/actions', { schema: actionListSchema, signal })

export const listPlaybooks = (
  p: { enabled?: boolean; applicableTo?: string } = {},
  signal?: AbortSignal,
) =>
  request('/response/playbooks', {
    schema: playbookListSchema,
    query: { enabled: p.enabled, applicable_to: p.applicableTo },
    signal,
  })
export const getPlaybook = (id: string, signal?: AbortSignal) =>
  request(`/response/playbooks/${id}`, { schema: playbookSchema, signal })
export const createPlaybook = (body: PlaybookBody) =>
  send('/response/playbooks', playbookSchema, body)
export const updatePlaybook = (
  id: string,
  body: Partial<PlaybookBody> & { expected_version: number },
) => send(`/response/playbooks/${id}`, playbookSchema, body, 'PATCH')

export const listExecutions = (p: ExecutionParams, signal?: AbortSignal) =>
  request('/response/executions', {
    schema: executionPageSchema,
    query: {
      incident_id: p.incidentId,
      playbook_id: p.playbookId,
      status: p.status.length ? p.status : undefined,
      cursor: p.cursor,
      limit: p.limit,
    },
    signal,
  })
export const getExecution = (id: string, signal?: AbortSignal) =>
  request(`/response/executions/${id}`, { schema: executionDetailSchema, signal })
export const launchPlaybook = (incidentId: string, playbookId: string, note?: string) =>
  send(`/response/incidents/${incidentId}/executions`, executionDetailSchema, {
    playbook_id: playbookId,
    note: note || undefined,
  })
export const decideExecution = (
  id: string,
  verb: 'approve' | 'reject' | 'cancel' | 'run',
  note?: string,
) =>
  send(`/response/executions/${id}/${verb}`, executionDetailSchema, verb === 'run' ? {} : { note })
