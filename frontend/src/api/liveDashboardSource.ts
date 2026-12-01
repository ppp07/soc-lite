import type { DashboardDataSource } from './dashboardSource'
import { request } from './http'
import type { AlertListItem } from './schemas/alerts'
import {
  alertsSeriesSchema,
  eventsSeriesSchema,
  summarySchema,
  topSchema,
} from './schemas/dashboard'
import type { IncidentListItem } from './schemas/incidents'
import { alertPageSchema, incidentPageSchema } from './schemas/workflow'

/**
 * The real dashboard: every figure comes from the backend's /dashboard/* aggregation endpoints
 * and the same alert/incident lists the rest of the app uses. Nothing is simulated or estimated.
 *
 * The dashboard's tables only know the four alert severities, so `info` items are requested out
 * (`min_severity=low`) and, defensively, dropped if one still arrives, instead of being
 * relabelled as something they are not.
 */
export function createLiveDashboardSource(): DashboardDataSource {
  return {
    kind: 'live',
    summary: (signal) => request('/dashboard/summary', { schema: summarySchema, signal }),
    eventsSeries: (signal) =>
      request('/dashboard/timeseries', {
        query: { metric: 'events' },
        schema: eventsSeriesSchema,
        signal,
      }),
    alertsSeries: (signal) =>
      request('/dashboard/timeseries', {
        query: { metric: 'alerts' },
        schema: alertsSeriesSchema,
        signal,
      }),
    top: (field, limit, signal) =>
      request('/dashboard/top', { query: { field, limit }, schema: topSchema, signal }),
    async recentAlerts(limit, signal) {
      const page = await request('/alerts', {
        query: { limit, min_severity: 'low' },
        schema: alertPageSchema,
        signal,
      })
      const items = page.items.flatMap((a): AlertListItem[] =>
        a.severity === 'info'
          ? []
          : [
              {
                id: a.id,
                rule_key: a.rule_key,
                title: a.title,
                severity: a.severity,
                status: a.status,
                first_seen: a.first_seen,
                last_seen: a.last_seen,
                count: a.count,
                // The backend does not extract hosts, so none are claimed.
                entities: { ips: a.entities.ips, users: a.entities.users, hosts: [] },
                mitre: a.mitre,
              },
            ],
      )
      return { items, next_cursor: page.next_cursor ?? null }
    },
    async recentIncidents(limit, signal) {
      const page = await request('/incidents', {
        query: { limit },
        schema: incidentPageSchema,
        signal,
      })
      const items = page.items.flatMap((i): IncidentListItem[] =>
        i.severity === 'info'
          ? []
          : [
              {
                id: i.id,
                number: i.reference,
                title: i.title,
                severity: i.severity,
                status: i.status,
                owner: i.assignee?.username ?? null,
                alert_count: i.alert_count,
                opened_at: i.created_at,
                updated_at: i.updated_at,
              },
            ],
      )
      return { items, next_cursor: page.next_cursor ?? null }
    },
  }
}
