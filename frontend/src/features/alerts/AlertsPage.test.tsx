import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it } from 'vitest'

import { MOBILE, renderApp } from '../../test/renderApp'
import { server } from '../../test/server'
import {
  makeAlert,
  makeIncidentDetail,
  mockSession,
  page,
  resetSession,
} from '../../test/workflowFixtures'
import type { Role } from '../../api/schemas/workflow'

afterEach(resetSession)

async function signIn(role: Role = 'analyst') {
  mockSession(role)
  const user = userEvent.setup()
  await user.type(await screen.findByLabelText('Username'), 'someone')
  await user.type(screen.getByLabelText('Password'), 'pw')
  await user.click(screen.getByRole('button', { name: 'Sign in' }))
  return user
}

const two = [
  makeAlert({ id: '1'.repeat(24), title: 'Brute force from 203.0.113.9' }),
  makeAlert({
    id: '2'.repeat(24),
    title: 'Port scan from 198.51.100.7',
    severity: 'medium',
    status: 'acknowledged',
    assignee: { id: 'x', username: 'bob' },
    incident: { id: 'i'.repeat(24), reference: 'INC-0007' },
  }),
]

describe('AlertsPage', () => {
  it('asks for sign-in and shows no data while signed out', async () => {
    renderApp('/alerts')
    expect(await screen.findByRole('heading', { level: 1, name: 'Alerts' })).toBeVisible()
    expect(await screen.findByLabelText('Username')).toBeVisible()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })

  it('reports a failed sign-in without leaking details', async () => {
    server.use(
      http.post('*/api/v1/auth/login', () =>
        HttpResponse.json(
          { type: 't', title: 'Unauthorized', status: 401, detail: 'secret internals' },
          { status: 401 },
        ),
      ),
    )
    const user = userEvent.setup()
    renderApp('/alerts')
    await user.type(await screen.findByLabelText('Username'), 'ann')
    await user.type(screen.getByLabelText('Password'), 'wrong')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Incorrect username or password.')
    expect(screen.getByLabelText('Password')).toHaveValue('')
  })

  it('lists real alerts from GET /alerts with status, assignee and incident', async () => {
    server.use(http.get('*/api/v1/alerts', () => HttpResponse.json(page(two))))
    renderApp('/alerts')
    await signIn()
    const table = await screen.findByRole('table', { name: /Alerts, newest first/ })
    expect(
      within(table).getByRole('link', { name: 'Brute force from 203.0.113.9' }),
    ).toHaveAttribute('href', `/alerts/${'1'.repeat(24)}`)
    expect(within(table).getByText('bob')).toBeVisible()
    expect(within(table).getByRole('link', { name: 'INC-0007' })).toBeVisible()
    expect(within(table).getByText('Acknowledged')).toBeVisible()
    // Sample data is gone from this page.
    expect(screen.queryByText('Sample data')).not.toBeInTheDocument()
  })

  it('sends filters to the API and keeps them in the URL', async () => {
    const requests: URLSearchParams[] = []
    server.use(
      http.get('*/api/v1/alerts', ({ request }) => {
        requests.push(new URL(request.url).searchParams)
        return HttpResponse.json(page(two))
      }),
    )
    const { router } = renderApp('/alerts')
    const user = await signIn()
    await screen.findByRole('table')
    await user.selectOptions(screen.getByLabelText('Status'), 'new')
    await user.selectOptions(screen.getByLabelText('Severity'), 'high')
    await user.selectOptions(await screen.findByLabelText('Assignee'), 'unassigned')
    await user.type(screen.getByLabelText('From (UTC)'), '2026-11-01')
    await user.type(screen.getByLabelText('To (UTC)'), '2026-11-02')
    await waitFor(() => {
      const last = requests.at(-1)
      expect(last?.getAll('status')).toEqual(['new'])
      expect(last?.getAll('severity')).toEqual(['high'])
      expect(last?.get('assignee')).toBe('unassigned')
      expect(last?.get('from')).toBe('2026-11-01T00:00:00Z')
      expect(last?.get('to')).toBe('2026-11-03T00:00:00Z') // inclusive day => next midnight
    })
    expect(router.state.location.search).toContain('status=new')
    await user.click(screen.getByRole('button', { name: 'Clear filters' }))
    await waitFor(() => {
      expect(router.state.location.search).toBe('')
    })
  })

  it('survives malformed date parameters in the URL and does not send them', async () => {
    const requests: URLSearchParams[] = []
    server.use(
      http.get('*/api/v1/alerts', ({ request }) => {
        requests.push(new URL(request.url).searchParams)
        return HttpResponse.json(page(two))
      }),
    )
    renderApp('/alerts?from=garbage&to=2026-99-99')
    await signIn()
    expect(await screen.findByRole('table')).toBeVisible()
    expect(requests.at(-1)?.has('from')).toBe(false)
    expect(requests.at(-1)?.has('to')).toBe(false)
  })

  it('treats stale or hand-edited filter values as no filter, not an error page', async () => {
    const requests: URLSearchParams[] = []
    server.use(
      http.get('*/api/v1/alerts', ({ request }) => {
        requests.push(new URL(request.url).searchParams)
        return HttpResponse.json(page(two))
      }),
    )
    renderApp('/alerts?status=closed&severity=nope&assignee=xyz&to=9999-12-31')
    await signIn()
    expect(await screen.findByRole('table')).toBeVisible()
    const sent = requests.at(-1)
    for (const key of ['status', 'severity', 'assignee', 'to']) expect(sent?.has(key)).toBe(false)
    // The controls show the real state ("any"), not a value that matches no option.
    expect(screen.getByLabelText('Status')).toHaveValue('')
  })

  it('clears the selection when the filters change', async () => {
    server.use(http.get('*/api/v1/alerts', () => HttpResponse.json(page(two))))
    renderApp('/alerts')
    const user = await signIn('analyst')
    await screen.findByRole('table')
    await user.click(screen.getByRole('checkbox', { name: /Brute force/ }))
    expect(screen.getByLabelText(/1 alert selected/)).toBeVisible()
    await user.selectOptions(screen.getByLabelText('Severity'), 'high')
    await waitFor(() => {
      expect(screen.queryByLabelText(/alert selected/)).not.toBeInTheDocument()
    })
  })

  it('drops a selected alert once someone else links it to an incident', async () => {
    let linked = false
    let body: unknown
    const three = [...two, makeAlert({ id: '3'.repeat(24), title: 'Spray from 192.0.2.4' })]
    server.use(
      http.get('*/api/v1/alerts', () =>
        HttpResponse.json(
          page(
            three.map((a) =>
              linked && a.id === '1'.repeat(24)
                ? { ...a, incident: { id: 'z'.repeat(24), reference: 'INC-0009' } }
                : a,
            ),
          ),
        ),
      ),
      http.post('*/api/v1/incidents', async ({ request }) => {
        body = await request.json()
        return HttpResponse.json(makeIncidentDetail(), { status: 201 })
      }),
      http.get('*/api/v1/incidents/*', () => HttpResponse.json(makeIncidentDetail())),
      http.get('*/api/v1/incidents/*/timeline', () => HttpResponse.json(page([]))),
    )
    const { queryClient } = renderApp('/alerts')
    const user = await signIn('analyst')
    await screen.findByRole('table')
    await user.click(screen.getByRole('checkbox', { name: /Brute force/ }))
    await user.click(screen.getByRole('checkbox', { name: /Spray/ }))
    expect(screen.getByLabelText(/2 alerts selected/)).toBeVisible()
    linked = true
    await queryClient.invalidateQueries()
    expect(await screen.findByLabelText(/1 alert selected/)).toBeVisible()
    expect(screen.getByRole('checkbox', { name: /Brute force/ })).toBeDisabled()
    await user.type(screen.getByLabelText(/Incident title/), 'Spray case')
    await user.click(screen.getByRole('button', { name: 'Create incident' }))
    await waitFor(() => {
      expect(body).toEqual({ title: 'Spray case', alert_ids: ['3'.repeat(24)] })
    })
  })

  it('ignores a reversed date range instead of showing an API error', async () => {
    const requests: URLSearchParams[] = []
    server.use(
      http.get('*/api/v1/alerts', ({ request }) => {
        requests.push(new URL(request.url).searchParams)
        return HttpResponse.json(page(two))
      }),
    )
    renderApp('/alerts?from=2026-11-30&to=2026-11-01')
    await signIn()
    expect(await screen.findByRole('table')).toBeVisible()
    expect(requests.at(-1)?.has('from')).toBe(false)
  })

  it('shows distinct empty states for no data and for no matches', async () => {
    server.use(http.get('*/api/v1/alerts', () => HttpResponse.json(page([]))))
    const first = renderApp('/alerts')
    await signIn()
    expect(await screen.findByText('No alerts yet')).toBeVisible()
    first.unmount()
    renderApp('/alerts?status=resolved')
    await signIn()
    expect(await screen.findByText('No alerts match these filters')).toBeVisible()
  })

  it('shows a plain-language error with a working retry', async () => {
    let calls = 0
    server.use(
      http.get('*/api/v1/alerts', () => {
        calls += 1
        return calls === 1
          ? HttpResponse.json({ type: 't', title: 'x', status: 503 }, { status: 503 })
          : HttpResponse.json(page(two))
      }),
    )
    renderApp('/alerts')
    const user = await signIn()
    expect(await screen.findByRole('alert')).toHaveTextContent('The backend is unavailable')
    await user.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByRole('table')).toBeVisible()
  })

  it('paginates with next and previous cursors', async () => {
    const cursors: (string | null)[] = []
    server.use(
      http.get('*/api/v1/alerts', ({ request }) => {
        const cursor = new URL(request.url).searchParams.get('cursor')
        cursors.push(cursor)
        return HttpResponse.json(cursor ? page([two[1]!]) : page([two[0]!], 'CURSOR1'))
      }),
    )
    renderApp('/alerts')
    const user = await signIn()
    await screen.findByText('Brute force from 203.0.113.9')
    await user.click(screen.getByRole('button', { name: 'Next' }))
    expect(await screen.findByText('Port scan from 198.51.100.7')).toBeVisible()
    expect(cursors).toContain('CURSOR1')
    await user.click(screen.getByRole('button', { name: 'Previous' }))
    expect(await screen.findByText('Brute force from 203.0.113.9')).toBeVisible()
  })

  it('lets an analyst create an incident from selected alerts', async () => {
    let body: unknown
    server.use(
      http.get('*/api/v1/alerts', () => HttpResponse.json(page(two))),
      http.post('*/api/v1/incidents', async ({ request }) => {
        body = await request.json()
        return HttpResponse.json(makeIncidentDetail(), { status: 201 })
      }),
      http.get('*/api/v1/incidents/*', () => HttpResponse.json(makeIncidentDetail())),
      http.get('*/api/v1/incidents/*/timeline', () => HttpResponse.json(page([]))),
    )
    const { router } = renderApp('/alerts')
    const user = await signIn('analyst')
    await screen.findByRole('table')
    // Alerts that already belong to an incident cannot be selected again.
    expect(screen.getByRole('checkbox', { name: /Port scan/ })).toBeDisabled()
    await user.click(screen.getByRole('checkbox', { name: /Brute force/ }))
    await user.type(screen.getByLabelText(/Incident title/), 'SSH campaign')
    await user.click(screen.getByRole('button', { name: 'Create incident' }))
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/incidents/${'b'.repeat(24)}`)
    })
    expect(body).toEqual({ title: 'SSH campaign', alert_ids: ['1'.repeat(24)] })
  })

  it('hides selection and creation from viewers (read-only)', async () => {
    server.use(http.get('*/api/v1/alerts', () => HttpResponse.json(page(two))))
    renderApp('/alerts')
    await signIn('viewer')
    await screen.findByRole('table')
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument()
  })

  it('works on a narrow screen (table scrolls in a labelled region)', async () => {
    server.use(http.get('*/api/v1/alerts', () => HttpResponse.json(page(two))))
    renderApp('/alerts', { width: MOBILE })
    await signIn()
    expect(await screen.findByRole('region', { name: /Alerts, newest first/ })).toHaveAttribute(
      'tabindex',
      '0',
    )
  })

  it('signs out and discards cached data when the server rejects the token', async () => {
    let calls = 0
    server.use(
      http.get('*/api/v1/alerts', () => {
        calls += 1
        return calls === 1
          ? HttpResponse.json(page(two))
          : HttpResponse.json({ type: 't', title: 'Unauthorized', status: 401 }, { status: 401 })
      }),
    )
    const { queryClient } = renderApp('/alerts')
    await signIn()
    await screen.findByRole('table')
    await queryClient.invalidateQueries()
    expect(await screen.findByLabelText('Username')).toBeVisible()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })
})
