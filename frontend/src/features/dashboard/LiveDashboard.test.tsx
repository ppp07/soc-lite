import { screen, within } from '@testing-library/react'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it } from 'vitest'

import { createLiveDashboardSource } from '../../api/liveDashboardSource'
import { setLiveStatus } from '../live/liveStatus'
import { renderApp } from '../../test/renderApp'
import { server } from '../../test/server'
import { makeAlert, makeIncident, page, resetSession } from '../../test/workflowFixtures'

afterEach(() => {
  resetSession()
  setLiveStatus('stopped')
})

const user = {
  id: '2'.repeat(24),
  username: 'ann',
  email: 'ann@example.com',
  role: 'analyst',
  is_active: true,
  created_at: '2026-12-01T00:00:00Z',
  last_login_at: null,
}

const summary = (over: object = {}) => ({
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
  ...over,
})

function mockBackend(summaryBody: object = summary()) {
  const hours = Array.from(
    { length: 24 },
    (_, i) => `2026-12-01T${String(i).padStart(2, '0')}:00:00Z`,
  )
  server.use(
    http.post('*/api/v1/auth/refresh', () =>
      HttpResponse.json({ access_token: 't', token_type: 'bearer', expires_in: 900, user }),
    ),
    http.get('*/api/v1/dashboard/summary', () => HttpResponse.json(summaryBody)),
    http.get('*/api/v1/dashboard/timeseries', ({ request }) =>
      new URL(request.url).searchParams.get('metric') === 'events'
        ? HttpResponse.json({
            metric: 'events',
            interval: 'hour',
            points: hours.map((ts) => ({ ts, value: 3 })),
          })
        : HttpResponse.json({
            metric: 'alerts',
            interval: 'hour',
            points: hours.map((ts) => ({ ts, critical: 0, high: 1, medium: 0, low: 0, info: 0 })),
          }),
    ),
    http.get('*/api/v1/dashboard/top', ({ request }) =>
      HttpResponse.json({
        field: new URL(request.url).searchParams.get('field'),
        items: [{ key: '203.0.113.9', count: 9 }],
      }),
    ),
    http.get('*/api/v1/alerts', () =>
      HttpResponse.json(
        page([makeAlert({ id: 'a'.repeat(24), title: 'Brute force from 203.0.113.9' })]),
      ),
    ),
    http.get('*/api/v1/incidents', () =>
      HttpResponse.json(
        page([
          makeIncident({ id: 'c'.repeat(24), reference: 'INC-0007', title: 'Credential attack' }),
        ]),
      ),
    ),
  )
}

const renderLive = () => renderApp('/dashboard', { dashboardSource: createLiveDashboardSource() })

describe('live dashboard', () => {
  it('shows real figures with no sample labelling, and states MTTR is unavailable', async () => {
    mockBackend()
    renderLive()
    const kpis = within(await screen.findByRole('region', { name: 'Key figures' }))
    expect(await kpis.findByText('Unavailable')).toBeVisible()
    expect(kpis.getByText(/No incidents were resolved in the last 24 hours/)).toBeVisible()
    expect(kpis.getByText('Open alerts').closest('div')).toHaveTextContent('4')
    // Snapshot figures have no stored history, so they claim no comparison.
    expect(kpis.getByText('Open alerts').closest('div')).not.toHaveTextContent(/prior 24 h/)
    // A figure with real history still states its direction in words.
    expect(kpis.getByText('Critical alerts').closest('div')).toHaveTextContent(
      'Up 100% vs prior 24 h',
    )
    expect(screen.queryByRole('note')).not.toBeInTheDocument()
    expect(screen.queryByText('Sample data')).not.toBeInTheDocument()
    expect(await screen.findByText('Brute force from 203.0.113.9')).toBeVisible()
    expect(await screen.findByText('Credential attack')).toBeVisible()
    expect(await screen.findByText('INC-0007')).toBeVisible()
  })

  it('shows a real MTTR with its sample size when incidents were resolved', async () => {
    mockBackend(
      summary({
        mttr_minutes: { available: true, value: 90, previous: 600, sample_size: 2, reason: null },
      }),
    )
    renderLive()
    const kpis = within(await screen.findByRole('region', { name: 'Key figures' }))
    expect(await kpis.findByText('1 h 30 min')).toBeVisible()
    expect(kpis.getByText('Mean of 2 resolved')).toBeVisible()
    expect(kpis.queryByText('Unavailable')).not.toBeInTheDocument()
  })

  it('says how fresh the data is, with and without the live stream', async () => {
    mockBackend()
    renderLive()
    expect(await screen.findByText(/Refreshing every 30 seconds/)).toBeVisible()
    setLiveStatus('live')
    expect(await screen.findByText(/Live: figures update as new events/)).toBeVisible()
  })

  it('states plainly that info-severity alerts are not in the severity views', async () => {
    mockBackend(
      summary({ alerts_by_severity: { critical: 2, high: 1, medium: 0, low: 1, info: 3 } }),
    )
    renderLive()
    expect(await screen.findByText('3 info-severity alerts are not included above.')).toBeVisible()
    expect(screen.getByText(/Info-severity alerts are not shown\./)).toBeVisible()
    expect(await screen.findByText(/Info-severity alerts are not listed\./)).toBeVisible()
  })

  it('labels the tables by what the backend really sorts on: creation time', async () => {
    mockBackend()
    renderLive()
    const incidents = await screen.findByRole('region', { name: 'Most recently created' })
    expect(within(incidents).getByText('Newest incidents first')).toBeVisible()
    expect(screen.queryByText(/most recently updated/i)).not.toBeInTheDocument()
    expect(screen.queryByText('Incident activity')).not.toBeInTheDocument()
  })

  it('requires sign-in: nothing is requested while signed out', async () => {
    mockBackend()
    server.use(http.post('*/api/v1/auth/refresh', () => new HttpResponse(null, { status: 401 })))
    let requested = false
    server.use(
      http.get('*/api/v1/dashboard/summary', () => {
        requested = true
        return HttpResponse.json(summary())
      }),
    )
    renderLive()
    expect(await screen.findByLabelText('Username')).toBeVisible()
    expect(requested).toBe(false)
  })

  it('reports a backend failure instead of inventing numbers', async () => {
    mockBackend()
    server.use(
      http.get('*/api/v1/dashboard/summary', () =>
        HttpResponse.json({ title: 'Boom', status: 500, type: 'x' }, { status: 500 }),
      ),
    )
    renderLive()
    expect(await screen.findByText(/Key figures unavailable/)).toBeVisible()
  })
})
