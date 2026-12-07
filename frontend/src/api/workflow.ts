import type { z } from 'zod'

import { request } from './http'
import {
  activityPageSchema,
  alertDetailSchema,
  alertPageSchema,
  assignableUsersSchema,
  activitySchema,
  incidentDetailSchema,
  incidentPageSchema,
  type AlertResolutionReason,
  type Priority,
  type ResolutionType,
} from './schemas/workflow'

/** Filters shared by the alert and incident lists. Empty arrays/strings are omitted. */
export interface ListParams {
  status: readonly string[]
  severity: readonly string[]
  assignee: string // '' | 'unassigned' | user id
  from: string // yyyy-mm-dd or ''
  to: string
  cursor?: string | undefined
  limit: number
  /** Incident list only. */
  origin?: 'auto' | 'manual' | undefined
  sort?: 'created_at' | '-created_at' | undefined
}

const dayStart = (d: string) => (d ? `${d}T00:00:00Z` : undefined)
/** `to` is exclusive on the server, so the chosen day is included by sending the next midnight. */
function dayEnd(d: string): string | undefined {
  if (!d) return undefined
  const next = new Date(`${d}T00:00:00Z`)
  if (Number.isNaN(next.getTime())) return undefined
  next.setUTCDate(next.getUTCDate() + 1)
  return next.toISOString().replace('.000Z', 'Z')
}

const listQuery = (p: ListParams) => ({
  status: p.status.length ? p.status : undefined,
  severity: p.severity.length ? p.severity : undefined,
  assignee: p.assignee || undefined,
  from: dayStart(p.from),
  to: dayEnd(p.to),
  cursor: p.cursor,
  limit: p.limit,
  origin: p.origin,
  sort: p.sort,
})

const post = <T>(
  path: string,
  schema: z.ZodType<T>,
  body?: unknown,
  method: 'POST' | 'PUT' = 'POST',
) => request(path, { method, body: body ?? {}, schema })

// --- alerts -------------------------------------------------------------------------------
export const listAlerts = (p: ListParams, signal?: AbortSignal) =>
  request('/alerts', { schema: alertPageSchema, query: listQuery(p), signal })
export const getAlert = (id: string, signal?: AbortSignal) =>
  request(`/alerts/${id}`, { schema: alertDetailSchema, signal })
export const getAlertHistory = (id: string, cursor?: string, signal?: AbortSignal) =>
  request(`/alerts/${id}/history`, {
    schema: activityPageSchema,
    query: { limit: 50, cursor },
    signal,
  })
export const acknowledgeAlert = (id: string) => post(`/alerts/${id}/acknowledge`, alertDetailSchema)
export const setAlertStatus = (
  id: string,
  body: { status: string; resolution?: AlertResolutionReason; note?: string },
) => post(`/alerts/${id}/status`, alertDetailSchema, body)
export const reopenAlert = (id: string, reason: string) =>
  post(`/alerts/${id}/reopen`, alertDetailSchema, { reason })
export const assignAlert = (id: string, assigneeId: string | null) =>
  post(`/alerts/${id}/assignee`, alertDetailSchema, { assignee_id: assigneeId }, 'PUT')
export const addAlertNote = (id: string, text: string) =>
  post(`/alerts/${id}/notes`, activitySchema, { text })

// --- incidents ----------------------------------------------------------------------------
export const listIncidents = (p: ListParams, signal?: AbortSignal) =>
  request('/incidents', { schema: incidentPageSchema, query: listQuery(p), signal })
export const getIncident = (id: string, signal?: AbortSignal) =>
  request(`/incidents/${id}`, { schema: incidentDetailSchema, signal })
export const getIncidentTimeline = (id: string, cursor?: string, signal?: AbortSignal) =>
  request(`/incidents/${id}/timeline`, {
    schema: activityPageSchema,
    query: { limit: 50, cursor },
    signal,
  })
export const createIncident = (body: {
  title: string
  description?: string
  alert_ids: string[]
  priority?: Priority
}) => post('/incidents', incidentDetailSchema, body)
export const updateIncident = (
  id: string,
  body: { title?: string; description?: string; priority?: Priority },
) => request(`/incidents/${id}`, { method: 'PATCH', body, schema: incidentDetailSchema })
export const assignIncident = (id: string, assigneeId: string | null) =>
  post(`/incidents/${id}/assignee`, incidentDetailSchema, { assignee_id: assigneeId }, 'PUT')
export const setIncidentStatus = (
  id: string,
  body: {
    status: string
    note?: string
    resolution?: { type: ResolutionType; summary: string; root_cause?: string }
  },
) => post(`/incidents/${id}/status`, incidentDetailSchema, body)
export const unlinkIncidentAlert = (id: string, alertId: string) =>
  request(`/incidents/${id}/alerts/${alertId}`, {
    method: 'DELETE',
    schema: incidentDetailSchema,
  })
export const addIncidentNote = (id: string, text: string) =>
  post(`/incidents/${id}/notes`, activitySchema, { text })

// --- people -------------------------------------------------------------------------------
export const listAssignable = (signal?: AbortSignal) =>
  request('/users/assignable', { schema: assignableUsersSchema, signal })
