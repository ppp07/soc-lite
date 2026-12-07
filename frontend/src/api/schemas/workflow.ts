import { z } from 'zod'

import {
  alertStatusSchema,
  incidentStatusSchema,
  isoDateTime,
  mitreRefSchema,
  page,
} from './common'

/**
 * LIVE contracts for alert/incident management (backend modules `detection` and `incidents`).
 * Distinct from the provisional dashboard schemas in alerts.ts / incidents.ts, which the sample
 * dashboard still uses until the dashboard goes live.
 */

export const liveSeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'info'])
export const roleSchema = z.enum(['viewer', 'analyst', 'admin'])
export const prioritySchema = z.enum(['p1', 'p2', 'p3', 'p4'])

export const alertResolutionReasonSchema = z.enum([
  'remediated',
  'benign_activity',
  'duplicate',
  'accepted_risk',
  'rule_tuning_needed',
  'test_activity',
  'other',
])
export const resolutionTypeSchema = z.enum([
  'remediated',
  'false_alarm',
  'benign',
  'risk_accepted',
  'other',
])

export const userRefSchema = z.object({ id: z.string(), username: z.string() })

export const alertSourceSchema = z.enum(['rule', 'ml'])

export const alertSchema = z.object({
  id: z.string(),
  /** Who raised it: the rule engine or the (advisory) ML detector. Older alerts default to rule. */
  source: alertSourceSchema.default('rule'),
  rule_key: z.string(),
  rule_name: z.string(),
  title: z.string(),
  description: z.string(),
  severity: liveSeveritySchema,
  severity_reason: z.string(),
  status: alertStatusSchema,
  first_seen: isoDateTime,
  last_seen: isoDateTime,
  count: z.number().int().nonnegative(),
  entities: z.object({ ips: z.array(z.string()), users: z.array(z.string()) }),
  mitre: z.array(mitreRefSchema),
  mitre_unmapped_reason: z.string().nullish(),
  evidence_event_ids: z.array(z.string()),
  created_at: isoDateTime,
  updated_at: isoDateTime,
  assignee: userRefSchema.nullish(),
  acknowledged_at: isoDateTime.nullish(),
  acknowledged_by: z.string().nullish(),
  resolution: z
    .object({
      reason: alertResolutionReasonSchema,
      note: z.string().nullish(),
      resolved_by: z.string(),
      resolved_at: isoDateTime,
    })
    .nullish(),
  incident: z.object({ id: z.string(), reference: z.string() }).nullish(),
})

export const evidenceEventSchema = z.object({
  id: z.string(),
  timestamp: isoDateTime,
  category: z.string(),
  action: z.string(),
  outcome: z.string(),
  severity: liveSeveritySchema,
  description: z.string(),
  source_ip: z.string().nullish(),
  destination_ip: z.string().nullish(),
  source_app: z.string().nullish(),
})

export const mlContributionSchema = z.object({
  feature: z.string(),
  label: z.string(),
  value: z.number(),
  baseline: z.number(),
  z: z.number(),
  direction: z.enum(['higher', 'lower']),
})
export const mlAlertInfoSchema = z.object({
  model_version: z.string(),
  anomaly_score: z.number(),
  threshold: z.number(),
  training_data_kind: z.string(),
  window_start: isoDateTime,
  window_end: isoDateTime,
  contributions: z.array(mlContributionSchema),
  explanation: z.string(),
  explanation_note: z.string(),
})

export const alertDetailSchema = alertSchema.extend({
  ml: mlAlertInfoSchema.nullish(),
  window_seconds: z.number().nullish(),
  rule_params: z.record(z.string(), z.unknown()),
  details: z.record(z.string(), z.unknown()),
  evidence: z.array(evidenceEventSchema),
})

export const alertPageSchema = page(alertSchema)

export const activityKindSchema = z.enum([
  'note',
  'acknowledged',
  'assigned',
  'unassigned',
  'status_changed',
  'reopened',
  'created',
  'updated',
  'alert_linked',
  'alert_unlinked',
  'incident_linked',
  'incident_unlinked',
  'response_requested',
  'response_approved',
  'response_rejected',
  'response_cancelled',
  'response_finished',
])

export const activitySchema = z.object({
  id: z.string(),
  kind: activityKindSchema,
  actor_id: z.string(),
  actor_username: z.string(),
  ts: isoDateTime,
  text: z.string().nullish(),
  data: z.record(z.string(), z.unknown()),
})
export const activityPageSchema = page(activitySchema)

export const incidentSchema = z.object({
  id: z.string(),
  reference: z.string(),
  title: z.string(),
  description: z.string(),
  severity: liveSeveritySchema,
  priority: prioritySchema,
  status: incidentStatusSchema,
  assignee: userRefSchema.nullish(),
  alert_count: z.number().int().nonnegative(),
  created_by: z.string(),
  created_at: isoDateTime,
  updated_at: isoDateTime,
  resolved_at: isoDateTime.nullish(),
  closed_at: isoDateTime.nullish(),
  resolution: z
    .object({
      type: resolutionTypeSchema,
      summary: z.string(),
      root_cause: z.string().nullish(),
      resolved_by: z.string(),
      resolved_at: isoDateTime,
    })
    .nullish(),
  closure: z.object({ note: z.string(), closed_by: z.string(), closed_at: isoDateTime }).nullish(),
  /** 'auto' = grouped by SOC-Lite (ADR-0018); older or manual incidents default to 'manual'. */
  origin: z.enum(['manual', 'auto']).default('manual'),
  entities: z
    .object({ ips: z.array(z.string()), users: z.array(z.string()) })
    .default({ ips: [], users: [] }),
  first_alert_at: isoDateTime.nullish(),
  last_alert_at: isoDateTime.nullish(),
  /** The earlier resolved or closed incident this automatic one follows, if any. */
  related_reference: z.string().nullish(),
})
export const correlationSignalSchema = z.object({
  type: z.enum(['source_ip', 'account']),
  value: z.string(),
})
export const alertCorrelationSchema = z.object({
  alert_id: z.string(),
  method: z.enum(['auto', 'manual']),
  role: z.string(),
  matched: z.string().nullish(),
  signals: z.array(correlationSignalSchema),
  gap_seconds: z.number().int().nullish(),
  linked_at: isoDateTime,
})
export const incidentDetailSchema = incidentSchema.extend({
  alerts: z.array(alertSchema),
  correlation: z.array(alertCorrelationSchema).default([]),
})
export const incidentPageSchema = page(incidentSchema)

export const assignableUsersSchema = z.object({
  items: z.array(z.object({ id: z.string(), username: z.string(), role: roleSchema })),
})

export const sessionUserSchema = z.object({
  id: z.string(),
  email: z.string(),
  username: z.string(),
  role: roleSchema,
  is_active: z.boolean(),
})
export const tokenResponseSchema = z.object({
  access_token: z.string(),
  token_type: z.literal('bearer'),
  expires_in: z.number(),
  user: sessionUserSchema.extend({ created_at: z.string(), last_login_at: z.string().nullish() }),
})

export type Alert = z.infer<typeof alertSchema>
export type AlertDetail = z.infer<typeof alertDetailSchema>
export type AlertPageData = z.infer<typeof alertPageSchema>
export type Activity = z.infer<typeof activitySchema>
export type ActivityPageData = z.infer<typeof activityPageSchema>
export type Incident = z.infer<typeof incidentSchema>
export type AlertCorrelation = z.infer<typeof alertCorrelationSchema>
export type IncidentDetail = z.infer<typeof incidentDetailSchema>
export type IncidentPageData = z.infer<typeof incidentPageSchema>
export type AssignableUser = z.infer<typeof assignableUsersSchema>['items'][number]
export type SessionUser = z.infer<typeof sessionUserSchema>
export type Role = z.infer<typeof roleSchema>
export type Priority = z.infer<typeof prioritySchema>
export type LiveSeverity = z.infer<typeof liveSeveritySchema>
export type AlertResolutionReason = z.infer<typeof alertResolutionReasonSchema>
export type ResolutionType = z.infer<typeof resolutionTypeSchema>

export const mlFeedbackVerdictSchema = z.enum(['true_positive', 'false_positive', 'unsure'])
export type MlFeedbackVerdict = z.infer<typeof mlFeedbackVerdictSchema>
export type MlAlertInfo = z.infer<typeof mlAlertInfoSchema>
