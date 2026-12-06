import { z } from 'zod'

import { request } from './http'
import {
  apiKeyCreatedSchema,
  sourceDetailSchema,
  sourceListSchema,
  sourceSchema,
  type SourceDetail,
} from './schemas/sources'

export const listSources = (signal?: AbortSignal) =>
  request('/sources', { schema: sourceListSchema, signal })

export const getSource = (id: string, signal?: AbortSignal): Promise<SourceDetail> =>
  request(`/sources/${encodeURIComponent(id)}`, { schema: sourceDetailSchema, signal })

export interface SourceCreate {
  name: string
  kind: string
  description: string
  allowed_apps: string[]
}
export const createSource = (body: SourceCreate) =>
  request('/sources', { method: 'POST', body, schema: sourceSchema })

export interface SourceChange {
  description?: string
  status?: 'active' | 'disabled'
  allowed_apps?: string[]
}
export const updateSource = (id: string, body: SourceChange) =>
  request(`/sources/${encodeURIComponent(id)}`, { method: 'PATCH', body, schema: sourceSchema })

/**
 * These two return the key's value, once. They are plain functions on purpose: a React Query
 * mutation would keep the response in the mutation cache. Callers hold the result in component
 * state only.
 */
export const issueKey = (sourceId: string, name: string) =>
  request(`/sources/${encodeURIComponent(sourceId)}/keys`, {
    method: 'POST',
    body: { name },
    schema: apiKeyCreatedSchema,
  })

export const rotateKey = (sourceId: string, keyId: string, graceHours: number) =>
  request(`/sources/${encodeURIComponent(sourceId)}/keys/${encodeURIComponent(keyId)}/rotate`, {
    method: 'POST',
    body: { grace_hours: graceHours },
    schema: apiKeyCreatedSchema,
  })

export const revokeKey = (keyId: string) =>
  request(`/api-keys/${encodeURIComponent(keyId)}`, {
    method: 'DELETE',
    schema: z.undefined(),
  })
