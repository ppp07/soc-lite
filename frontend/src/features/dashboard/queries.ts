import { useQuery } from '@tanstack/react-query'

import { queryKeys, type DashboardRange, type TopField } from '../../api/queryKeys'
import { useDashboardSource } from './dataSource'

const RANGE: DashboardRange = '24h'
/** Floor for freshness: the stream pushes hints, but polling guarantees correctness without it. */
export const POLL_MS = 30_000

const livePolling = (kind: string) => (kind === 'live' ? { refetchInterval: POLL_MS } : {})

export function useDashboardSummary() {
  const source = useDashboardSource()
  return useQuery({
    queryKey: queryKeys.dashboard.summary(source.kind, RANGE),
    queryFn: ({ signal }) => source.summary(signal),
    ...livePolling(source.kind),
  })
}

export function useEventsSeries() {
  const source = useDashboardSource()
  return useQuery({
    queryKey: queryKeys.dashboard.events(source.kind, RANGE),
    queryFn: ({ signal }) => source.eventsSeries(signal),
    ...livePolling(source.kind),
  })
}

export function useAlertsSeries() {
  const source = useDashboardSource()
  return useQuery({
    queryKey: queryKeys.dashboard.alertsBySeverity(source.kind, RANGE),
    queryFn: ({ signal }) => source.alertsSeries(signal),
    ...livePolling(source.kind),
  })
}

export function useTopList(field: TopField, limit: number) {
  const source = useDashboardSource()
  return useQuery({
    queryKey: queryKeys.dashboard.top(source.kind, field, limit, RANGE),
    queryFn: ({ signal }) => source.top(field, limit, signal),
    ...livePolling(source.kind),
  })
}

export function useRecentAlerts(limit: number) {
  const source = useDashboardSource()
  return useQuery({
    queryKey: queryKeys.alerts.list(source.kind, { limit }),
    queryFn: ({ signal }) => source.recentAlerts(limit, signal),
    ...livePolling(source.kind),
  })
}

export function useRecentIncidents(limit: number) {
  const source = useDashboardSource()
  return useQuery({
    queryKey: queryKeys.incidents.list(source.kind, { limit }),
    queryFn: ({ signal }) => source.recentIncidents(limit, signal),
    ...livePolling(source.kind),
  })
}
