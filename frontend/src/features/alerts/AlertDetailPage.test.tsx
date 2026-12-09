import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it } from 'vitest'

import type { Role } from '../../api/schemas/workflow'
import { renderApp } from '../../test/renderApp'
import { server } from '../../test/server'
import { makeAlertDetail, mockSession, page, resetSession } from '../../test/workflowFixtures'

afterEach(resetSession)

const ID = 'a'.repeat(24)
const PATH = `/alerts/${ID}`

async function open(role: Role = 'analyst') {
  mockSession(role)
  const user = userEvent.setup()
  renderApp(PATH)
  await user.type(await screen.findByLabelText('Username'), 'x')
  await user.type(screen.getByLabelText('Password'), 'pw')
  await user.click(screen.getByRole('button', { name: 'Sign in' }))
  await screen.findByRole('heading', { name: /Repeated failed logins/ })
  return user
}

function backend(detail = makeAlertDetail()) {
  const calls: { path: string; body: unknown }[] = []
  let current = detail
  server.use(
    http.get(`*/api/v1/alerts/${ID}`, () => HttpResponse.json(current)),
    http.get(`*/api/v1/alerts/${ID}/history`, () => HttpResponse.json(page([]))),
    http.post(`*/api/v1/alerts/${ID}/acknowledge`, () => {
      calls.push({ path: 'acknowledge', body: null })
      current = { ...current, status: 'acknowledged' }
      return HttpResponse.json(current)
    }),
    http.post(`*/api/v1/alerts/${ID}/status`, async ({ request }) => {
      const body = (await request.json()) as { status: 'resolved' }
      calls.push({ path: 'status', body })
      current = { ...current, status: body.status }
      return HttpResponse.json(current)
    }),
    http.post(`*/api/v1/alerts/${ID}/notes`, async ({ request }) => {
      calls.push({ path: 'notes', body: await request.json() })
      return HttpResponse.json(
        {
          id: 'n1',
          kind: 'note',
          actor_id: 'u',
          actor_username: 'ann',
          ts: '2026-11-30T09:05:00Z',
          text: 'checked',
          data: {},
        },
        { status: 201 },
      )
    }),
  )
  return calls
}

describe('AlertDetailPage', () => {
  it('shows real evidence as text, MITRE mapping and the reason for the severity', async () => {
    backend()
    await open()
    const evidence = screen.getByRole('table', { name: /Events that triggered this alert/ })
    // Event text is attacker-influenced: it must render literally, never as markup.
    expect(
      within(evidence).getByText('Failed SSH login for invalid user <b>root</b>'),
    ).toBeVisible()
    expect(within(evidence).queryByRole('strong')).not.toBeInTheDocument()
    expect(screen.getByText(/Credential Access · Brute Force/)).toBeVisible()
    expect(screen.getByText('More than 20 failures')).toBeVisible()
  })

  it('explains a pseudonymous account handle and keeps the advisory description visible', async () => {
    backend(
      makeAlertDetail({
        entities: { ips: ['203.0.113.9'], users: ['acct-0123456789abcdef'] },
        description:
          '3 refused administrative requests for account acct-0123456789abcdef. Confirm the account role. Nothing is locked automatically.',
      }),
    )
    await open()
    expect(screen.getByText('acct-0123456789abcdef')).toBeVisible()
    expect(screen.getByText(/pseudonym for a customer account/)).toBeVisible()
    expect(screen.getByText(/Nothing is locked automatically/)).toBeVisible()
  })

  it('shows no pseudonym note for an ordinary account name', async () => {
    backend(makeAlertDetail({ entities: { ips: ['203.0.113.9'], users: ['root'] } }))
    await open()
    expect(screen.queryByText(/pseudonym for a customer account/)).not.toBeInTheDocument()
  })

  it('acknowledges the alert and shows the new status', async () => {
    const calls = backend()
    const user = await open()
    await user.click(screen.getByRole('button', { name: 'Acknowledge' }))
    expect(await screen.findByText('Alert acknowledged.')).toBeVisible()
    expect(calls).toEqual([{ path: 'acknowledge', body: null }])
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'Acknowledge' })).not.toBeInTheDocument()
    })
  })

  it('requires a resolution reason before an alert can be closed', async () => {
    const calls = backend()
    const user = await open()
    await user.selectOptions(screen.getByLabelText('Change status'), 'resolved')
    const close = screen.getByRole('button', { name: 'Close alert' })
    expect(close).toBeDisabled()
    await user.selectOptions(screen.getByLabelText('Resolution reason'), 'other')
    expect(close).toBeDisabled() // "other" needs a note
    await user.type(screen.getByLabelText('Note (required)'), 'lab scanner')
    expect(close).toBeEnabled()
    await user.click(close)
    expect(await screen.findByText('Status updated.')).toBeVisible()
    expect(calls[0]).toEqual({
      path: 'status',
      body: { status: 'resolved', resolution: 'other', note: 'lab scanner' },
    })
    // Closed: offers reopening, not further status changes.
    expect(await screen.findByRole('button', { name: 'Reopen alert' })).toBeDisabled()
  })

  it('does not send a note typed for a status the user then moved away from', async () => {
    const calls = backend()
    const user = await open()
    const status = screen.getByLabelText('Change status')
    await user.selectOptions(status, 'resolved')
    await user.selectOptions(screen.getByLabelText('Resolution reason'), 'other')
    await user.type(screen.getByLabelText('Note (required)'), 'meant for closing')
    await user.selectOptions(status, 'in_progress')
    await user.click(screen.getByRole('button', { name: 'Update status' }))
    await waitFor(() => {
      expect(calls).toHaveLength(1)
    })
    expect(calls[0]).toEqual({ path: 'status', body: { status: 'in_progress' } })
  })

  it('adds a note', async () => {
    const calls = backend()
    const user = await open()
    await user.type(screen.getByLabelText('Add a note'), 'checked')
    await user.click(screen.getByRole('button', { name: 'Add note' }))
    expect(await screen.findByText('Note added.')).toBeVisible()
    expect(calls).toEqual([{ path: 'notes', body: { text: 'checked' } }])
  })

  it('shows the API error when an action is refused', async () => {
    backend()
    server.use(
      http.post(`*/api/v1/alerts/${ID}/acknowledge`, () =>
        HttpResponse.json(
          {
            type: 't',
            title: 'Conflict',
            status: 409,
            detail: 'The alert was changed by someone else.',
          },
          { status: 409 },
        ),
      ),
    )
    const user = await open()
    await user.click(screen.getByRole('button', { name: 'Acknowledge' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('changed by someone else')
  })

  it('is read-only for viewers', async () => {
    backend()
    await open('viewer')
    expect(screen.getByText(/You have read-only access/)).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Acknowledge' })).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Add a note')).not.toBeInTheDocument()
  })

  it('shows a not-found error for an unknown alert', async () => {
    mockSession()
    server.use(
      http.get(`*/api/v1/alerts/${ID}`, () =>
        HttpResponse.json({ type: 't', title: 'Not Found', status: 404 }, { status: 404 }),
      ),
      http.get(`*/api/v1/alerts/${ID}/history`, () => HttpResponse.json(page([]))),
    )
    const user = userEvent.setup()
    renderApp(PATH)
    await user.type(await screen.findByLabelText('Username'), 'x')
    await user.type(screen.getByLabelText('Password'), 'pw')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Not found')
  })
})
