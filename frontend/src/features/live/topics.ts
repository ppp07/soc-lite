import type { QueryClient } from '@tanstack/react-query'

import { queryKeys } from '../../api/queryKeys'

/**
 * The server says WHAT kind of data changed; this says which cached queries that makes stale.
 * Invalidation only marks queries stale and refetches the ones on screen, through the normal
 * authenticated endpoints, so the stream itself never carries data.
 */
export function invalidateTopics(client: QueryClient, topics: readonly string[]): void {
  // An empty list means "we may have missed something": refresh every live view.
  const all = topics.length === 0
  const wants = (topic: string) => all || topics.includes(topic)
  if (wants('dashboard') || wants('events')) {
    void client.invalidateQueries({ queryKey: queryKeys.dashboard.all('live') })
  }
  // ['alerts','live'] also covers the dashboard's "recent alerts" (keyed by source = live).
  if (wants('alerts')) void client.invalidateQueries({ queryKey: queryKeys.alerts.liveAll() })
  if (wants('incidents')) void client.invalidateQueries({ queryKey: queryKeys.incidents.liveAll() })
}
