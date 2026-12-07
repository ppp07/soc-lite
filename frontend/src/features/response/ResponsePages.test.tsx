import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it } from 'vitest'

import type { Role } from '../../api/schemas/workflow'
import { renderApp } from '../../test/renderApp'
import {
  EX_ID,
  INC_ID,
  PB_ID,
  makeExecution,
  makeExecutionDetail,
  makePlaybook,
  makeStep,
} from '../../test/responseFixtures'
import { server } from '../../test/server'
import { makeIncidentDetail, mockSession, page, resetSession } from '../../test/workflowFixtures'

afterEach(resetSession)

async function signInAt(path: string, role: Role = 'analyst') {
  mockSession(role)
  const user = userEvent.setup()
  const rendered = renderApp(path)
  await user.type(await screen.findByLabelText('Username'), 'x')
  await user.type(screen.getByLabelText('Password'), 'pw')
  await user.click(screen.getByRole('button', { name: 'Sign in' }))
  return { user, ...rendered }
}

describe('Response page', () => {
  it('states that everything is a simulation and lists executions', async () => {
    server.use(
      http.get('*/api/v1/response/executions', () =>
        HttpResponse.json(
          page([
            makeExecution(),
            makeExecution({ id: 'f'.repeat(24), reference: 'RSP-000002', status: 'completed' }),
          ]),
        ),
      ),
    )
    await signInAt('/response')
    expect(await screen.findByText(/Simulation only\./)).toBeVisible()
    const table = await screen.findByRole('table', { name: /executions, newest first/ })
    expect(within(table).getByRole('link', { name: 'RSP-000001' })).toHaveAttribute(
      'href',
      `/response/executions/${EX_ID}`,
    )
    expect(within(table).getAllByText('Simulated')).toHaveLength(2)
    expect(within(table).getByText('Pending approval')).toBeVisible()
    expect(within(table).getByText('Completed')).toBeVisible()
  })

  it('explains an empty list, and offers retry after an error', async () => {
    let fail = true
    server.use(
      http.get('*/api/v1/response/executions', () =>
        fail
          ? HttpResponse.json({ type: 't', title: 'x', status: 500 }, { status: 500 })
          : HttpResponse.json(page([])),
      ),
    )
    const { user } = await signInAt('/response')
    expect(await screen.findByRole('alert')).toHaveTextContent('The server had a problem')
    fail = false
    await user.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByText('No executions yet')).toBeVisible()
  })

  it('filters executions by status', async () => {
    let search = new URLSearchParams()
    server.use(
      http.get('*/api/v1/response/executions', ({ request }) => {
        search = new URL(request.url).searchParams
        return HttpResponse.json(page([]))
      }),
    )
    const { user } = await signInAt('/response')
    await screen.findByText('No executions yet')
    await user.selectOptions(screen.getByLabelText('Status'), 'failed')
    expect(await screen.findByText('No executions match this status')).toBeVisible()
    expect(search.getAll('status')).toEqual(['failed'])
  })

  it('lists playbooks and only offers creation to administrators', async () => {
    server.use(
      http.get('*/api/v1/response/playbooks', () =>
        HttpResponse.json({
          items: [
            makePlaybook(),
            makePlaybook({ id: 'q'.repeat(24), name: 'Off', enabled: false }),
          ],
        }),
      ),
      http.get('*/api/v1/response/executions', () => HttpResponse.json(page([]))),
    )
    const { user } = await signInAt('/response?tab=playbooks', 'analyst')
    const table = await screen.findByRole('table', { name: 'Playbook definitions' })
    expect(
      within(table).getByRole('link', { name: 'Contain a brute-force source' }),
    ).toHaveAttribute('href', `/response/playbooks/${PB_ID}`)
    expect(within(table).getByText('Disabled')).toBeVisible()
    expect(screen.queryByRole('link', { name: /New playbook/ })).not.toBeInTheDocument()
    await user.click(screen.getByRole('tab', { name: 'Executions' }))
    expect(await screen.findByText('No executions yet')).toBeVisible()
  })

  it('shows an administrator the new-playbook link', async () => {
    server.use(http.get('*/api/v1/response/playbooks', () => HttpResponse.json({ items: [] })))
    await signInAt('/response?tab=playbooks', 'admin')
    expect(await screen.findByText('No playbooks yet')).toBeVisible()
    expect(screen.getByRole('link', { name: /New playbook/ })).toHaveAttribute(
      'href',
      '/response/playbooks/new',
    )
  })
})

describe('Playbook editor', () => {
  it('creates a playbook with structured parameters only', async () => {
    let body: Record<string, unknown> | undefined
    server.use(
      http.post('*/api/v1/response/playbooks', async ({ request }) => {
        body = (await request.json()) as Record<string, unknown>
        return HttpResponse.json(makePlaybook({ name: 'Mine' }), { status: 201 })
      }),
      http.get(`*/api/v1/response/playbooks/${PB_ID}`, () =>
        HttpResponse.json(makePlaybook({ name: 'Mine' })),
      ),
    )
    const { user } = await signInAt('/response/playbooks/new', 'admin')
    await user.type(await screen.findByLabelText('Name'), 'Mine')
    await user.selectOptions(screen.getByLabelText('Step 1 action'), 'notify_analyst')
    await user.type(screen.getByLabelText('Step 1 note'), '$(rm -rf /) is just text')
    await user.click(screen.getByRole('button', { name: 'Create playbook' }))
    await waitFor(() => {
      expect(body).toBeDefined()
    })
    const steps = body?.['steps'] as { action: string; params: Record<string, unknown> }[]
    expect(steps[0]?.action).toBe('notify_analyst')
    expect(steps[0]?.params).toEqual({
      channel: 'in_app',
      template: 'incident_summary',
      note: '$(rm -rf /) is just text',
    })
    expect(Object.keys(steps[0] ?? {}).sort()).toEqual([
      'action',
      'condition',
      'depends_on',
      'id',
      'params',
    ])
  })

  it('forces approval on when a step would be impactful', async () => {
    const { user } = await signInAt('/response/playbooks/new', 'admin')
    await user.selectOptions(await screen.findByLabelText('Step 1 action'), 'block_ip')
    const box = screen.getByRole('checkbox', { name: /Require administrator approval/ })
    expect(box).toBeChecked()
    expect(box).toBeDisabled()
  })

  it('shows the server validation message when saving fails', async () => {
    server.use(
      http.post('*/api/v1/response/playbooks', () =>
        HttpResponse.json(
          {
            type: 't',
            title: 'Validation failed',
            status: 422,
            detail: 'step b depends on a later step',
          },
          { status: 422 },
        ),
      ),
    )
    const { user } = await signInAt('/response/playbooks/new', 'admin')
    await user.type(await screen.findByLabelText('Name'), 'Broken')
    await user.click(screen.getByRole('button', { name: 'Create playbook' }))
    expect(await screen.findByRole('alert')).toBeVisible()
  })

  it('sends the version being edited and reports a conflict', async () => {
    let body: Record<string, unknown> | undefined
    server.use(
      http.get(`*/api/v1/response/playbooks/${PB_ID}`, () => HttpResponse.json(makePlaybook())),
      http.patch(`*/api/v1/response/playbooks/${PB_ID}`, async ({ request }) => {
        body = (await request.json()) as Record<string, unknown>
        return HttpResponse.json(
          { type: 't', title: 'Conflict', status: 409, detail: 'changed by someone else' },
          { status: 409 },
        )
      }),
    )
    const { user } = await signInAt(`/response/playbooks/${PB_ID}`, 'admin')
    await user.click(await screen.findByRole('button', { name: 'Save new version' }))
    expect(await screen.findByRole('alert')).toBeVisible()
    expect(body?.['expected_version']).toBe(1)
  })

  it('is read-only for analysts', async () => {
    server.use(
      http.get(`*/api/v1/response/playbooks/${PB_ID}`, () => HttpResponse.json(makePlaybook())),
    )
    await signInAt(`/response/playbooks/${PB_ID}`, 'analyst')
    expect(await screen.findByText('You have read-only access to playbooks.')).toBeVisible()
    expect(screen.queryByRole('button', { name: /Save/ })).not.toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'Playbook steps' })).toBeVisible()
  })
})

describe('Execution detail and approval', () => {
  const detailBackend = (initial = makeExecutionDetail()) => {
    const calls: { verb: string; body: unknown }[] = []
    let current = initial
    server.use(
      http.get(`*/api/v1/response/executions/${EX_ID}`, () => HttpResponse.json(current)),
      ...(['approve', 'reject', 'cancel', 'run'] as const).map((verb) =>
        http.post(`*/api/v1/response/executions/${EX_ID}/${verb}`, async ({ request }) => {
          calls.push({ verb, body: await request.json() })
          const next = {
            approve: 'approved',
            reject: 'rejected',
            cancel: 'cancelled',
            run: 'completed',
          } as const
          current = { ...current, status: next[verb] }
          return HttpResponse.json(current)
        }),
      ),
    )
    return calls
  }

  it('lets an administrator approve a pending run', async () => {
    const calls = detailBackend()
    const { user } = await signInAt(`/response/executions/${EX_ID}`, 'admin')
    expect(await screen.findByText(/Simulation only\./)).toBeVisible()
    await user.click(await screen.findByRole('button', { name: 'Approve simulation' }))
    expect(await screen.findByText('Approved')).toBeVisible()
    expect(calls[0]?.verb).toBe('approve')
  })

  it('requires a reason to reject', async () => {
    const calls = detailBackend()
    const { user } = await signInAt(`/response/executions/${EX_ID}`, 'admin')
    const reject = await screen.findByRole('button', { name: 'Reject' })
    expect(reject).toBeDisabled()
    await user.type(screen.getByLabelText('Decision note'), 'Too broad')
    await user.click(reject)
    expect(await screen.findByText('Rejected.')).toBeVisible()
    expect(calls[0]).toEqual({ verb: 'reject', body: { note: 'Too broad' } })
  })

  it('does not offer approval to analysts', async () => {
    detailBackend()
    await signInAt(`/response/executions/${EX_ID}`, 'analyst')
    expect(await screen.findByText(/waiting for an administrator/)).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Approve simulation' })).not.toBeInTheDocument()
  })

  it('warns the requester that self-approval is refused', async () => {
    detailBackend(makeExecutionDetail({ requested_by: { id: '3'.repeat(24), username: 'root' } }))
    await signInAt(`/response/executions/${EX_ID}`, 'admin')
    expect(await screen.findByText(/You requested this run/)).toBeVisible()
  })

  it('shows a refused approval from the server', async () => {
    detailBackend()
    server.use(
      http.post(`*/api/v1/response/executions/${EX_ID}/approve`, () =>
        HttpResponse.json(
          {
            type: 't',
            title: 'Forbidden',
            status: 403,
            detail: 'You cannot approve a request you made yourself.',
          },
          { status: 403 },
        ),
      ),
    )
    const { user } = await signInAt(`/response/executions/${EX_ID}`, 'admin')
    await user.click(await screen.findByRole('button', { name: 'Approve simulation' }))
    expect(await screen.findByRole('alert')).toBeVisible()
  })

  it('runs an approved execution for an analyst', async () => {
    const calls = detailBackend(makeExecutionDetail({ status: 'approved' }))
    const { user } = await signInAt(`/response/executions/${EX_ID}`, 'analyst')
    await user.click(await screen.findByRole('button', { name: 'Run simulation' }))
    expect(await screen.findByText('Simulation finished.')).toBeVisible()
    expect(calls[0]?.verb).toBe('run')
  })

  it('shows step outcomes, reasons, errors and results as text', async () => {
    detailBackend(
      makeExecutionDetail({
        status: 'partially_completed',
        steps: [
          makeStep({
            status: 'completed',
            result: {
              simulated: true,
              summary: 'Summarised <b>1</b> alert',
              note: '<img src=x onerror=alert(1)>',
            },
          }),
          makeStep({
            id: 'block',
            action: 'block_ip',
            label: 'Block suspicious IP',
            status: 'failed',
            error: 'No source IP addresses were available to block.',
          }),
          makeStep({
            id: 'notify',
            action: 'notify_analyst',
            label: 'Notify analysts',
            status: 'skipped',
            skipped_reason: 'dependency_not_met:block',
          }),
        ],
        summary: { total: 3, completed: 1, failed: 1, skipped: 1, cancelled: 0 },
      }),
    )
    const { container } = await signInAt(`/response/executions/${EX_ID}`, 'viewer')
    const steps = await screen.findByRole('list', { name: 'Execution steps' })
    expect(within(steps).getByText('Summarised <b>1</b> alert')).toBeVisible()
    expect(within(steps).getByText('No source IP addresses were available to block.')).toBeVisible()
    expect(within(steps).getByText(/Skipped because step “block” did not complete/)).toBeVisible()
    expect(container.querySelector('img')).toBeNull()
    expect(screen.getByText('Partially completed')).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Approve simulation' })).not.toBeInTheDocument()
  })

  it('shows loading failure with retry', async () => {
    server.use(
      http.get(`*/api/v1/response/executions/${EX_ID}`, () =>
        HttpResponse.json({ type: 't', title: 'Not found', status: 404 }, { status: 404 }),
      ),
    )
    await signInAt(`/response/executions/${EX_ID}`, 'viewer')
    expect(await screen.findByRole('alert')).toBeVisible()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeVisible()
  })
})

describe('Incident response history', () => {
  const incidentBackend = () => {
    let launched: unknown
    server.use(
      http.get(`*/api/v1/incidents/${INC_ID}`, () => HttpResponse.json(makeIncidentDetail())),
      http.get(`*/api/v1/incidents/${INC_ID}/timeline`, () => HttpResponse.json(page([]))),
      http.get('*/api/v1/response/executions', ({ request }) => {
        expect(new URL(request.url).searchParams.get('incident_id')).toBe(INC_ID)
        return HttpResponse.json(page([makeExecution({ status: 'completed' })]))
      }),
      http.get('*/api/v1/response/playbooks', () => HttpResponse.json({ items: [makePlaybook()] })),
      http.post(`*/api/v1/response/incidents/${INC_ID}/executions`, async ({ request }) => {
        launched = await request.json()
        return HttpResponse.json(makeExecutionDetail(), { status: 201 })
      }),
    )
    return () => launched
  }

  it('shows past runs and requests a new one', async () => {
    const launched = incidentBackend()
    const { user } = await signInAt(`/incidents/${INC_ID}`, 'analyst')
    const card = await screen.findByRole('region', { name: 'Simulated response' })
    expect(await within(card).findByText('RSP-000001')).toBeVisible()
    await user.selectOptions(await within(card).findByLabelText('Playbook'), PB_ID)
    expect(within(card).getByText(/administrator must approve/)).toBeVisible()
    await user.click(within(card).getByRole('button', { name: 'Request simulated run' }))
    expect(await within(card).findByText('Requested. See the list below.')).toBeVisible()
    expect(launched()).toEqual({ playbook_id: PB_ID })
  })

  it('is read-only for viewers', async () => {
    incidentBackend()
    await signInAt(`/incidents/${INC_ID}`, 'viewer')
    const card = await screen.findByRole('region', { name: 'Simulated response' })
    expect(await within(card).findByText('RSP-000001')).toBeVisible()
    expect(
      within(card).queryByRole('button', { name: 'Request simulated run' }),
    ).not.toBeInTheDocument()
  })

  it('does not offer a new run on a closed incident', async () => {
    incidentBackend()
    server.use(
      http.get(`*/api/v1/incidents/${INC_ID}`, () =>
        HttpResponse.json(makeIncidentDetail({ status: 'closed' })),
      ),
    )
    await signInAt(`/incidents/${INC_ID}`, 'analyst')
    const card = await screen.findByRole('region', { name: 'Simulated response' })
    expect(within(card).queryByLabelText('Playbook')).not.toBeInTheDocument()
  })
})
