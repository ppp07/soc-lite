import { z } from 'zod'

import { isoDateTime } from './common'

/**
 * LIVE contracts for the source registry and its API keys (backend `SourceOut`, `SourceDetail`,
 * `ApiKeyPublic`, `ApiKeyCreated`). Field names are checked against the backend's recorded
 * responses by `sources.contract.test.ts`.
 *
 * `apiKeyCreatedSchema` is the one response that carries a secret (`api_key`, shown once). It must
 * only ever be held in component state: see `features/sources/useIssuedKey.ts`.
 */
export const SOURCE_KINDS = [
  'generic_http',
  'agent',
  'syslog_forwarder',
  'webhook',
  'other',
] as const
export const sourceKindSchema = z.enum(SOURCE_KINDS)
export const sourceStatusSchema = z.enum(['active', 'disabled'])

export const sourceStatsSchema = z.object({
  batches: z.number().int(),
  accepted: z.number().int(),
  duplicates: z.number().int(),
  rejected: z.number().int(),
  failed: z.number().int(),
  rate_limited: z.number().int(),
})

export const apiKeyPublicSchema = z.object({
  id: z.string(),
  name: z.string(),
  key_prefix: z.string(),
  scopes: z.array(z.string()),
  created_at: isoDateTime,
  last_used_at: isoDateTime.nullable().optional(),
  revoked: z.boolean(),
  source_id: z.string().nullable().optional(),
  expires_at: isoDateTime.nullable().optional(),
})
export type ApiKeyPublic = z.infer<typeof apiKeyPublicSchema>

export const sourceSchema = z.object({
  id: z.string(),
  name: z.string(),
  kind: sourceKindSchema,
  description: z.string(),
  status: sourceStatusSchema,
  allowed_apps: z.array(z.string()),
  created_by: z.string(),
  created_at: isoDateTime,
  updated_at: isoDateTime,
  last_seen_at: isoDateTime.nullable().optional(),
  last_error_at: isoDateTime.nullable().optional(),
  last_error: z.string().nullable().optional(),
  stats: sourceStatsSchema,
  active_keys: z.number().int(),
})
export type Source = z.infer<typeof sourceSchema>

export const sourceDetailSchema = sourceSchema.extend({ keys: z.array(apiKeyPublicSchema) })
export type SourceDetail = z.infer<typeof sourceDetailSchema>
export const sourceListSchema = z.object({ items: z.array(sourceSchema) })

export const apiKeyCreatedSchema = apiKeyPublicSchema.extend({ api_key: z.string() })
export type ApiKeyCreated = z.infer<typeof apiKeyCreatedSchema>

export const apiKeyListSchema = z.object({ items: z.array(apiKeyPublicSchema) })
