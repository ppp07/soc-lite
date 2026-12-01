import { z } from 'zod'

import { request } from './http'
import { isoDateTime } from './schemas/common'
import { mlFeedbackVerdictSchema, type MlFeedbackVerdict } from './schemas/workflow'

const metricSchema = z.number().nullable()

const evaluationSchema = z
  .object({
    data_kind: z.string().optional(),
    notice: z.string().optional(),
    sample_size_notice: z.string().optional(),
    protocol: z.record(z.string(), z.unknown()).optional(),
    metrics: z
      .object({
        windows: z.number().optional(),
        attack_windows: z.number().optional(),
        prevalence: metricSchema.optional(),
        precision: metricSchema.optional(),
        recall: metricSchema.optional(),
        false_positive_rate: metricSchema.optional(),
        f1: metricSchema.optional(),
        roc_auc: metricSchema.optional(),
        average_precision: metricSchema.optional(),
        holdout_alert_rate: metricSchema.optional(),
        recall_overall: metricSchema.optional(),
        attack_windows_unscored_too_few_events: z.number().optional(),
        projected_precision_by_prevalence: z.record(z.string(), metricSchema).optional(),
        confidence_intervals_95: z
          .record(z.string(), z.tuple([z.number(), z.number()]).nullable())
          .optional(),
      })
      .optional(),
    per_scenario: z
      .record(
        z.string(),
        z.object({
          injected: z.number(),
          scored: z.number(),
          detected: z.number(),
          recall_of_injected: metricSchema,
          recall_ci_95: z.tuple([z.number(), z.number()]).nullish(),
        }),
      )
      .optional(),
  })
  .passthrough()

const runSchema = z.object({
  status: z.enum(['ok', 'no_model', 'model_error', 'timeout', 'error', 'disabled']),
  started_at: isoDateTime,
  finished_at: isoDateTime,
  model_version: z.string().nullish(),
  events_scanned: z.number(),
  windows_scored: z.number(),
  windows_skipped_few_events: z.number(),
  anomalies: z.number(),
  alerts_created: z.number(),
  alerts_updated: z.number(),
  alerts_unchanged: z.number(),
  alerts_suppressed: z.number(),
  alerts_capped: z.number(),
})

export const mlStatusSchema = z.object({
  enabled: z.boolean(),
  running: z.boolean(),
  advisory_only: z.literal(true),
  model: z
    .object({
      version: z.string(),
      created_at: isoDateTime,
      threshold: z.number(),
      window_seconds: z.number(),
      training_data_kind: z.string(),
      training_windows: z.number().nullable(),
      evaluation: evaluationSchema,
    })
    .nullable(),
  last_run: runSchema.nullable(),
  feedback: z.object({
    total: z.number(),
    true_positive: z.number(),
    false_positive: z.number(),
    unsure: z.number(),
    precision: z.number().nullable(),
    minimum_judged_for_precision: z.number(),
    note: z.string(),
  }),
  notice: z.string(),
})
export type MlStatus = z.infer<typeof mlStatusSchema>

const feedbackOutSchema = z.object({
  alert_id: z.string(),
  verdict: mlFeedbackVerdictSchema,
  note: z.string().nullable(),
  by: z.string(),
  updated_at: isoDateTime,
})

export const getMlStatus = (signal?: AbortSignal) =>
  request('/ml/status', { schema: mlStatusSchema, signal })

export const startMlRun = () =>
  request('/ml/run', { method: 'POST', body: {}, schema: z.object({ status: z.string() }) })

export const submitMlFeedback = (alertId: string, verdict: MlFeedbackVerdict, note?: string) =>
  request(`/alerts/${alertId}/ml-feedback`, {
    method: 'PUT',
    body: note ? { verdict, note } : { verdict },
    schema: feedbackOutSchema,
  })
