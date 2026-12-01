import { z } from 'zod'

import { isoDateTime } from './common'

/**
 * Dashboard contracts for /dashboard/* (live: backend module `dashboard`). A metric the backend
 * cannot support is reported as unavailable, never estimated: `previous` is null when no history
 * is stored, and `mttr_minutes.available` is false when nothing qualifies.
 */

const kpi = z.object({ value: z.number(), previous: z.number().nullable() })
const count = z.number().int().nonnegative()

/** GET /dashboard/summary */
export const summarySchema = z.object({
  window: z.object({ from: isoDateTime, to: isoDateTime }),
  events_per_minute: kpi,
  open_alerts: kpi,
  critical_alerts: kpi,
  open_incidents: kpi,
  /** Mean incident creation-to-resolution time in minutes, for incidents resolved in the window. */
  mttr_minutes: z.object({
    available: z.boolean(),
    value: z.number().nullable(),
    previous: z.number().nullable(),
    sample_size: count,
    reason: z.string().nullish(),
  }),
  alerts_by_severity: z.object({
    critical: count,
    high: count,
    medium: count,
    low: count,
    /** Alerts the detection engine rated info (absent in older/simulated data). */
    info: count.default(0),
  }),
})

/** GET /dashboard/timeseries?metric=events */
export const eventsSeriesSchema = z.object({
  metric: z.literal('events'),
  interval: z.literal('hour'),
  points: z.array(z.object({ ts: isoDateTime, value: z.number().int().nonnegative() })),
})

/** GET /dashboard/timeseries?metric=alerts (stacked by severity) */
export const alertsSeriesSchema = z.object({
  metric: z.literal('alerts'),
  interval: z.literal('hour'),
  points: z.array(
    z.object({
      ts: isoDateTime,
      critical: z.number().int().nonnegative(),
      high: z.number().int().nonnegative(),
      medium: z.number().int().nonnegative(),
      low: z.number().int().nonnegative(),
      info: count.default(0),
    }),
  ),
})

/** GET /dashboard/top?field=source_ip|user */
export const topSchema = z.object({
  field: z.enum(['source_ip', 'user']),
  items: z.array(z.object({ key: z.string(), count: z.number().int().nonnegative() })),
})

export type DashboardSummary = z.infer<typeof summarySchema>
export type EventsSeries = z.infer<typeof eventsSeriesSchema>
export type AlertsSeries = z.infer<typeof alertsSeriesSchema>
export type TopList = z.infer<typeof topSchema>
