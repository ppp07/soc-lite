import { HttpResponse, http } from 'msw'
import { describe, expect, it } from 'vitest'

import { server } from '../test/server'
import { makeAlert, makeIncident, page } from '../test/workflowFixtures'
import { createLiveDashboardSource } from './liveDashboardSource'

const source = createLiveDashboardSource()

describe('live dashboard source', () => {
  it('is labelled live and calls the aggregation endpoints', async () => {
    expect(source.kind).toBe('live')
    const urls: string[] = []
    server.use(
      http.get('*/api/v1/dashboard/timeseries', ({ request }) => {
        urls.push(new URL(request.url).search)
        return HttpResponse.json({ metric: 'events', interval: 'hour', points: [] })
      }),
      http.get('*/api/v1/dashboard/top', ({ request }) => {
        urls.push(new URL(request.url).search)
        return HttpResponse.json({ field: 'user', items: [{ key: 'root', count: 3 }] })
      }),
    )
    await source.eventsSeries()
    expect(await source.top('user', 5)).toEqual({
      field: 'user',
      items: [{ key: 'root', count: 3 }],
    })
    expect(urls).toEqual(['?metric=events', '?field=user&limit=5'])
  })

  it('parses a summary with unavailable MTTR and no stored history', async () => {
    server.use(
      http.get('*/api/v1/dashboard/summary', () =>
        HttpResponse.json({
          window: { from: '2026-12-01T00:00:00Z', to: '2026-12-02T00:00:00Z' },
          generated_at: '2026-12-02T00:00:00Z',
          events_per_minute: { value: 1.5, previous: 0.5 },
          events_total: { value: 2160, previous: 720 },
          open_alerts: { value: 4, previous: null },
          critical_alerts: { value: 2, previous: 1 },
          open_incidents: { value: 2, previous: null },
          mttr_minutes: {
            available: false,
            value: null,
            previous: null,
            sample_size: 0,
            reason: 'No incidents were resolved in the last 24 hours.',
          },
          alerts_by_severity: { critical: 2, high: 1, medium: 0, low: 1, info: 0 },
        }),
      ),
    )
    const summary = await source.summary()
    expect(summary.open_alerts.previous).toBeNull()
    expect(summary.mttr_minutes).toMatchObject({ available: false, value: null })
  })

  it('asks for real alerts only above info, and reshapes them without inventing hosts', async () => {
    let search = ''
    server.use(
      http.get('*/api/v1/alerts', ({ request }) => {
        search = new URL(request.url).search
        return HttpResponse.json(
          page([
            makeAlert({
              id: 'a'.repeat(24),
              severity: 'high',
              entities: { ips: ['1.2.3.4'], users: ['root'] },
            }),
            makeAlert({ id: 'b'.repeat(24), severity: 'info' }),
          ]),
        )
      }),
    )
    const result = await source.recentAlerts(5)
    expect(search).toBe('?limit=5&min_severity=low')
    expect(result.items).toHaveLength(1) // an info alert is dropped, not relabelled
    expect(result.items[0]).toMatchObject({
      id: 'a'.repeat(24),
      severity: 'high',
      entities: { ips: ['1.2.3.4'], users: ['root'], hosts: [] },
    })
  })

  it('maps incidents: reference to number, assignee to owner, created to opened', async () => {
    server.use(
      http.get('*/api/v1/incidents', () =>
        HttpResponse.json(
          page([
            makeIncident({
              id: 'c'.repeat(24),
              reference: 'INC-0042',
              severity: 'critical',
              assignee: { id: 'x', username: 'bob' },
              created_at: '2026-12-01T10:00:00Z',
            }),
            makeIncident({ id: 'd'.repeat(24), reference: 'INC-0043', assignee: null }),
          ]),
        ),
      ),
    )
    const { items } = await source.recentIncidents(5)
    expect(items[0]).toMatchObject({
      number: 'INC-0042',
      owner: 'bob',
      opened_at: '2026-12-01T10:00:00Z',
    })
    expect(items[1]?.owner).toBeNull()
  })

  it('rejects a response that does not match the contract', async () => {
    server.use(
      http.get('*/api/v1/dashboard/top', () => HttpResponse.json({ field: 'password', items: [] })),
    )
    await expect(source.top('user', 5)).rejects.toMatchObject({ kind: 'parse' })
  })
})
