import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it } from 'vitest'

import type { Role } from '../../api/schemas/workflow'
import { renderApp } from '../../test/renderApp'
import { server } from '../../test/server'
import {
  makeAlert,
  makeIncident,
  makeIncidentDetail,
  mockSession,
  page,
  resetSession,
} from '../../test/workflowFixtures'

afterEach(resetSession)

const ID = 'b'.repeat(24)

async function signInAt(path: string, role: Role = 'analyst') {
  mockSession(role)
  const user = userEvent.setup()
  const rendered = renderApp(path)
  await user.type(await screen.findByLabelText('Username'), 'x')
  await user.type(screen.getByLabelText('Password'), 'pw')
  await user.click(screen.getByRole('button', { name: 'Sign in' }))
  return { user, ...rendered }
}

describe('IncidentsPage', () => {
  it('lists incidents from the API with reference, priority and alert count', async () => {
    server.use(
      http.get('*/api/v1/incidents', () =>
        HttpResponse.json(
          page([
            makeIncident(),
            makeIncident({
              id: 'c'.repeat(24),
              reference: 'INC-0002',
              title: 'Second case',
              status: 'closed',
              assignee: { id: 'x', username: 'bob' },
              alert_count: 3,
            }),
          ]),
        ),
      ),
    )
    await signInAt('/incidents')
    const table = await screen.findByRole('table', { name: /Incidents, newest first/ })
    expect(within(table).getByRole('link', { name: 'INC-0001' })).toHaveAttribute(
      'href',
      `/incidents/${ID}`,
    )
    expect(within(table).getAllByText('P2 · High')).toHaveLength(2)
    expect(within(table).getByText('Closed')).toBeVisible()
    expect(within(table).getByText('3')).toBeVisible()
    expect(screen.queryByText('Sample data')).not.toBeInTheDocument()
  })

  it('sends filters, and explains an empty list', async () => {
    let search = new URLSearchParams()
    server.use(
      http.get('*/api/v1/incidents', ({ request }) => {
        search = new URL(request.url).searchParams
        return HttpResponse.json(page([]))
      }),
    )
    const { user } = await signInAt('/incidents')
    expect(await screen.findByText('No incidents yet')).toBeVisible()
    await user.selectOptions(screen.getByLabelText('Status'), 'investigating')
    expect(await screen.findByText('No incidents match these filters')).toBeVisible()
    expect(search.getAll('status')).toEqual(['investigating'])
  })

  it('shows an error state with retry', async () => {
    server.use(
      http.get('*/api/v1/incidents', () =>
        HttpResponse.json({ type: 't', title: 'x', status: 500 }, { status: 500 }),
      ),
    )
    await signInAt('/incidents')
    expect(await screen.findByRole('alert')).toHaveTextContent('The server had a problem')
    expect(screen.getByRole('button', { name: 'Try again' })).toBeVisible()
  })
})

function detailBackend(initial = makeIncidentDetail()) {
  const calls: { path: string; body: unknown }[] = []
  let current = initial
  server.use(
    http.get(`*/api/v1/incidents/${ID}`, () => HttpResponse.json(current)),
    http.get(`*/api/v1/incidents/${ID}/timeline`, () =>
      HttpResponse.json(
        page([
          {
            id: 't1',
            kind: 'note',
            actor_id: 'u',
            actor_username: 'ann',
            ts: '2026-11-30T09:05:00Z',
            text: 'Pivoting on <i>IP</i>',
            data: {},
          },
          {
            id: 't2',
            kind: 'created',
            actor_id: 'u',
            actor_username: 'ann',
            ts: '2026-11-30T09:00:00Z',
            data: { alerts: 1 },
          },
        ]),
      ),
    ),
    http.post(`*/api/v1/incidents/${ID}/status`, async ({ request }) => {
      const body = (await request.json()) as { status: 'investigating' }
      calls.push({ path: 'status', body })
      current = { ...current, status: body.status }
      return HttpResponse.json(current)
    }),
    http.delete(`*/api/v1/incidents/${ID}/alerts/*`, ({ request }) => {
      calls.push({ path: 'unlink', body: new URL(request.url).pathname.split('/').pop() })
      current = { ...current, alerts: [], alert_count: 0 }
      return HttpResponse.json(current)
    }),
  )
  return calls
}

describe('IncidentDetailPage', () => {
  it('shows linked alerts, notes and the timeline', async () => {
    detailBackend()
    await signInAt(`/incidents/${ID}`)
    expect(await screen.findByRole('heading', { name: 'SSH brute force campaign' })).toBeVisible()
    const alerts = screen.getByRole('table', { name: /Alerts linked to this incident/ })
    expect(within(alerts).getByRole('link', { name: /Repeated failed logins/ })).toHaveAttribute(
      'href',
      `/alerts/${'a'.repeat(24)}`,
    )
    const timeline = await screen.findByRole('list', { name: 'Incident timeline' })
    // Notes render as text, never as markup.
    expect(within(timeline).getByText('Pivoting on <i>IP</i>')).toBeVisible()
    expect(within(timeline).getByText(/created this incident from 1 alert/)).toBeVisible()
  })

  it('moves an open incident to investigating', async () => {
    const calls = detailBackend()
    const { user } = await signInAt(`/incidents/${ID}`)
    await screen.findByRole('heading', { name: 'SSH brute force campaign' })
    const statusSelect = screen.getByLabelText('Change status')
    // Only valid next states are offered: no "Closed" straight from open.
    expect(within(statusSelect).queryByRole('option', { name: 'Closed' })).not.toBeInTheDocument()
    await user.selectOptions(statusSelect, 'investigating')
    await user.click(screen.getByRole('button', { name: 'Update status' }))
    expect(await screen.findByText('Status updated.')).toBeVisible()
    expect(calls).toEqual([{ path: 'status', body: { status: 'investigating' } }])
  })

  it('requires resolution details to resolve', async () => {
    const calls = detailBackend(makeIncidentDetail({ status: 'investigating' }))
    const { user } = await signInAt(`/incidents/${ID}`)
    await screen.findByRole('heading', { name: 'SSH brute force campaign' })
    await user.selectOptions(screen.getByLabelText('Change status'), 'resolved')
    const resolve = screen.getByRole('button', { name: 'Resolve incident' })
    expect(resolve).toBeDisabled()
    await user.selectOptions(screen.getByLabelText('Resolution type'), 'remediated')
    await user.type(screen.getByLabelText(/What happened/), 'short')
    expect(resolve).toBeDisabled() // under 10 characters
    await user.type(screen.getByLabelText(/What happened/), ' and now long enough')
    expect(resolve).toBeEnabled()
    await user.click(resolve)
    await waitFor(() => {
      expect(calls).toHaveLength(1)
    })
    expect(calls[0]).toEqual({
      path: 'status',
      body: {
        status: 'resolved',
        resolution: { type: 'remediated', summary: 'short and now long enough' },
      },
    })
  })

  it('requires a closure note, and lets an analyst unlink an alert', async () => {
    const calls = detailBackend(makeIncidentDetail({ status: 'resolved' }))
    const { user } = await signInAt(`/incidents/${ID}`)
    await screen.findByRole('heading', { name: 'SSH brute force campaign' })
    await user.selectOptions(screen.getByLabelText('Change status'), 'closed')
    expect(screen.getByRole('button', { name: 'Close incident' })).toBeDisabled()
    await user.type(screen.getByLabelText('Closure note (required)'), 'Verified fixed')
    expect(screen.getByRole('button', { name: 'Close incident' })).toBeEnabled()
    await user.click(screen.getByRole('button', { name: /Unlink alert/ }))
    expect(await screen.findByText('Alert unlinked.')).toBeVisible()
    expect(calls).toEqual([{ path: 'unlink', body: 'a'.repeat(24) }])
  })

  it('does not send a closure note after the user switches to another status', async () => {
    const calls = detailBackend(makeIncidentDetail({ status: 'resolved' }))
    const { user } = await signInAt(`/incidents/${ID}`)
    await screen.findByRole('heading', { name: 'SSH brute force campaign' })
    const status = screen.getByLabelText('Change status')
    await user.selectOptions(status, 'closed')
    await user.type(screen.getByLabelText('Closure note (required)'), 'FP, closing')
    await user.selectOptions(status, 'investigating')
    // Reopening needs its own reason: the closure text was not carried over.
    expect(screen.getByLabelText('Reason (required)')).toHaveValue('')
    await user.type(screen.getByLabelText('Reason (required)'), 'New IOC')
    await user.click(screen.getByRole('button', { name: 'Reopen' }))
    await waitFor(() => {
      expect(calls[0]).toEqual({
        path: 'status',
        body: { status: 'investigating', note: 'New IOC' },
      })
    })
  })

  it('shows an owner who is no longer assignable instead of a wrong or blank value', async () => {
    detailBackend(makeIncidentDetail({ assignee: { id: 'c'.repeat(24), username: 'carol' } }))
    await signInAt(`/incidents/${ID}`)
    const select = await screen.findByLabelText('Assignee')
    await waitFor(() => {
      expect(select).toHaveDisplayValue('carol (no longer assignable)')
    })
    expect(screen.getByRole('button', { name: 'Assign' })).toBeDisabled()
  })

  it('tells analysts a closed incident can only be reopened by an admin', async () => {
    detailBackend(
      makeIncidentDetail({
        status: 'closed',
        closure: { note: 'All done', closed_by: 'ann', closed_at: '2026-11-30T10:00:00Z' },
        alerts: [makeAlert()],
      }),
    )
    await signInAt(`/incidents/${ID}`, 'analyst')
    expect(await screen.findByText(/Only an admin can reopen it/)).toBeVisible()
    expect(screen.getByText('All done')).toBeVisible()
    expect(screen.queryByRole('button', { name: /Unlink alert/ })).not.toBeInTheDocument()
  })

  it('lets an admin reopen a closed incident with a reason', async () => {
    const calls = detailBackend(makeIncidentDetail({ status: 'closed' }))
    const { user } = await signInAt(`/incidents/${ID}`, 'admin')
    await screen.findByRole('heading', { name: 'SSH brute force campaign' })
    await user.selectOptions(screen.getByLabelText('Change status'), 'investigating')
    expect(screen.getByRole('button', { name: 'Reopen' })).toBeDisabled()
    await user.type(screen.getByLabelText('Reason (required)'), 'New IOC')
    await user.click(screen.getByRole('button', { name: 'Reopen' }))
    await waitFor(() => {
      expect(calls[0]).toEqual({
        path: 'status',
        body: { status: 'investigating', note: 'New IOC' },
      })
    })
  })

  it('is read-only for viewers', async () => {
    detailBackend()
    await signInAt(`/incidents/${ID}`, 'viewer')
    expect(await screen.findByText(/You have read-only access/)).toBeVisible()
    expect(screen.queryByLabelText('Change status')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Unlink alert/ })).not.toBeInTheDocument()
  })
})

describe('Automatic grouping (list)', () => {
  it('marks automatic incidents and filters and orders by the URL choices', async () => {
    const seen: URLSearchParams[] = []
    server.use(
      http.get('*/api/v1/incidents', ({ request }) => {
        seen.push(new URL(request.url).searchParams)
        return HttpResponse.json(
          page([
            makeIncident({
              origin: 'auto',
              title: 'Activity from 198.51.100.7: 3 related alert(s)',
            }),
            makeIncident({ id: 'c'.repeat(24), reference: 'INC-0002', title: 'Manual case' }),
          ]),
        )
      }),
    )
    const { user } = await signInAt('/incidents')
    const table = await screen.findByRole('table', { name: /Incidents, newest first/ })
    const autoRow = within(table)
      .getByText(/Activity from 198.51.100.7/)
      .closest('tr')!
    expect(within(autoRow).getByText('Auto')).toBeVisible()
    const manualRow = within(table).getByText('Manual case').closest('tr')!
    expect(within(manualRow).queryByText('Auto')).not.toBeInTheDocument()
    expect(seen.at(-1)?.get('origin')).toBeNull()
    expect(seen.at(-1)?.get('sort')).toBe('-created_at')

    await user.selectOptions(screen.getByLabelText('Origin'), 'auto')
    await waitFor(() => {
      expect(seen.at(-1)?.get('origin')).toBe('auto')
    })
    await user.selectOptions(screen.getByLabelText('Order'), 'oldest')
    await waitFor(() => {
      expect(seen.at(-1)?.get('sort')).toBe('created_at')
    })
    expect(await screen.findByRole('table', { name: /Incidents, oldest first/ })).toBeVisible()
  })

  it('ignores an unknown origin or order in the URL instead of sending it', async () => {
    const seen: URLSearchParams[] = []
    server.use(
      http.get('*/api/v1/incidents', ({ request }) => {
        seen.push(new URL(request.url).searchParams)
        return HttpResponse.json(page([]))
      }),
    )
    await signInAt('/incidents?origin=%24ne&order=sideways')
    expect(await screen.findByText('No incidents yet')).toBeVisible()
    expect(seen.at(-1)?.get('origin')).toBeNull()
    expect(seen.at(-1)?.get('sort')).toBe('-created_at')
  })

  it('clears the origin and order together with the other filters', async () => {
    server.use(http.get('*/api/v1/incidents', () => HttpResponse.json(page([]))))
    const { user } = await signInAt('/incidents?origin=auto&order=oldest')
    expect(await screen.findByText('No incidents match these filters')).toBeVisible()
    await user.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(await screen.findByText('No incidents yet')).toBeVisible()
    expect(screen.getByLabelText('Origin')).toHaveValue('')
  })
})

describe('Automatic grouping (detail)', () => {
  const A = 'a'.repeat(24)
  const B = 'd'.repeat(24)
  const auto = () =>
    makeIncidentDetail({
      origin: 'auto',
      created_by: 'system',
      related_reference: 'INC-0000',
      entities: { ips: ['198.51.100.7', '<b>not-an-ip</b>'], users: ['alice'] },
      first_alert_at: '2026-11-30T08:00:00Z',
      last_alert_at: '2026-11-30T08:30:00Z',
      alerts: [
        makeAlert({ id: A, title: 'Brute force from 198.51.100.7' }),
        makeAlert({
          id: B,
          title: 'Success after failures <i>x</i>',
          entities: { ips: ['198.51.100.7'], users: ['alice'] },
        }),
      ],
      correlation: [
        {
          alert_id: A,
          method: 'auto',
          role: 'seed',
          matched: null,
          signals: [],
          gap_seconds: 0,
          linked_at: '2026-11-30T09:00:00Z',
        },
        {
          alert_id: B,
          method: 'auto',
          role: 'related',
          matched: A,
          signals: [{ type: 'source_ip', value: '198.51.100.7' }],
          gap_seconds: 600,
          linked_at: '2026-11-30T09:00:00Z',
        },
      ],
    })

  it('explains why each alert is in an automatic incident, with links to events and alerts', async () => {
    detailBackend(auto())
    await signInAt(`/incidents/${ID}`)
    const card = await screen.findByRole('region', { name: 'Why these alerts are grouped' })
    expect(within(card).getByText('Earliest alert of the group')).toBeVisible()
    expect(within(card).getByText('Related to an earlier alert')).toBeVisible()
    expect(
      within(card).getByText(
        /Shares source IP 198\.51\.100\.7 with “Brute force from 198\.51\.100\.7”, 10 min apart\./,
      ),
    ).toBeVisible()
    expect(within(card).getByText(/Follows an earlier incident.*INC-0000/)).toBeVisible()
    const eventLinks = within(card).getAllByRole('link', { name: 'Show events from 198.51.100.7' })
    expect(eventLinks.length).toBeGreaterThanOrEqual(2)
    for (const link of eventLinks) expect(link.getAttribute('href')).toMatch(/^\/events\?/)
    expect(
      within(card).getByRole('link', { name: 'Brute force from 198.51.100.7' }),
    ).toHaveAttribute('href', `/alerts/${A}`)
    expect(screen.getByText('Grouped automatically')).toBeVisible()
    expect(screen.getByText('SOC-Lite (automatic grouping)')).toBeVisible()
  })

  it('shows hostile values as text and never links a non-IP entity', async () => {
    detailBackend(auto())
    await signInAt(`/incidents/${ID}`)
    const card = await screen.findByRole('region', { name: 'Why these alerts are grouped' })
    expect(within(card).getByText('<b>not-an-ip</b>')).toBeVisible()
    expect(within(card).queryByRole('link', { name: /not-an-ip/ })).not.toBeInTheDocument()
    expect(within(card).getByText('Success after failures <i>x</i>')).toBeVisible()
    expect(card.querySelector('b, i')).toBeNull()
  })

  it('shows no correlation card for an incident created by an analyst', async () => {
    detailBackend()
    await signInAt(`/incidents/${ID}`)
    expect(await screen.findByRole('heading', { name: 'SSH brute force campaign' })).toBeVisible()
    expect(screen.queryByText('Why these alerts are grouped')).not.toBeInTheDocument()
  })

  it('says when an alert was linked by an analyst inside an automatic incident', async () => {
    const detail = auto()
    detail.correlation = [
      { ...detail.correlation[0]!, alert_id: A, method: 'manual', role: 'manual', signals: [] },
    ]
    detailBackend(detail)
    await signInAt(`/incidents/${ID}`)
    expect(await screen.findByText('Linked by an analyst')).toBeVisible()
    expect(screen.getByText(/no automatic reason applies/)).toBeVisible()
  })
})
