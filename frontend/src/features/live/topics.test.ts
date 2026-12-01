import { QueryClient } from '@tanstack/react-query'
import { describe, expect, it } from 'vitest'

import { queryKeys } from '../../api/queryKeys'
import { invalidateTopics } from './topics'

function seeded() {
  const client = new QueryClient()
  const keys = {
    summary: queryKeys.dashboard.summary('live', '24h'),
    recentAlerts: queryKeys.alerts.list('live', { limit: 5 }),
    recentIncidents: queryKeys.incidents.list('live', { limit: 5 }),
    alertList: queryKeys.alerts.liveList({ status: [] }),
    incidentList: queryKeys.incidents.liveList({ status: [] }),
    sample: queryKeys.dashboard.summary('sample', '24h'),
  }
  for (const key of Object.values(keys)) client.setQueryData(key, { ok: true })
  const stale = () =>
    Object.fromEntries(
      Object.entries(keys).map(([name, key]) => [name, client.getQueryState(key)?.isInvalidated]),
    )
  return { client, stale }
}

describe('invalidateTopics', () => {
  it('alerts: live alert views, incident-independent, never the sample cache', () => {
    const { client, stale } = seeded()
    invalidateTopics(client, ['alerts'])
    expect(stale()).toMatchObject({
      recentAlerts: true,
      alertList: true,
      summary: false,
      incidentList: false,
      sample: false,
    })
  })

  it('dashboard and events: live dashboard figures only', () => {
    for (const topic of ['dashboard', 'events']) {
      const { client, stale } = seeded()
      invalidateTopics(client, [topic])
      expect(stale()).toMatchObject({ summary: true, alertList: false, sample: false })
    }
  })

  it('incidents: live incident views, including the dashboard table', () => {
    const { client, stale } = seeded()
    invalidateTopics(client, ['incidents'])
    expect(stale()).toMatchObject({ recentIncidents: true, incidentList: true, alertList: false })
  })

  it('an empty list (resync after a gap) refreshes every live view, still not the sample cache', () => {
    const { client, stale } = seeded()
    invalidateTopics(client, [])
    expect(stale()).toMatchObject({
      summary: true,
      recentAlerts: true,
      recentIncidents: true,
      alertList: true,
      incidentList: true,
      sample: false,
    })
  })

  it('ignores topics it does not know', () => {
    const { client, stale } = seeded()
    invalidateTopics(client, ['nonsense'])
    expect(Object.values(stale()).every((v) => v === false)).toBe(true)
  })
})
