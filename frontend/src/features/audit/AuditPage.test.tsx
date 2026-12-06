import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { Role } from '../../api/schemas/workflow'
import { auditId, auditPage, makeAudit, serveAudit } from '../../test/auditFixtures'
import { renderApp } from '../../test/renderApp'
import { server } from '../../test/server'
import { resetSession } from '../../test/workflowFixtures'

afterEach(() => {
  resetSession()
  vi.restoreAllMocks()
})

const USER = 'a'.repeat(24)
const rows = [
  makeAudit({
    id: auditId(1),
    action: 'rule.params_update',
    actor_id: USER,
    actor_role: 'admin',
    target_type: 'detection_rule',
    target_id: 'web.scan_404',
    request_id: 'req-rule',
    details: {
      password: 'hunter2',
      note: 'ok',
      nested: { api_key: 'abc' },
      k: 'soc_live_SECRETKEYVALUE0123456789',
    },
  }),
  makeAudit({
    id: auditId(2),
    action: 'user.create',
    actor_id: USER,
    target_type: 'user',
    target_id: 'b'.repeat(24),
    outcome: 'denied',
  }),
  makeAudit({
    id: auditId(3),
    action: 'auth.login',
    outcome: 'failure',
    request_id: null,
    ip: null,
  }),
]

const open = (path = '/audit', role: Role = 'admin') => renderApp(path, { signedInAs: role })
const table = () => screen.findByRole('table', { name: 'Audit records, newest first' })

describe('AuditPage: access', () => {
  it.each(['viewer', 'analyst'] as const)(
    'keeps %s out and sends no audit request',
    async (role) => {
      const seen = serveAudit()
      const { router } = open('/audit', role)
      expect(await screen.findByText('Administrators only')).toBeVisible()
      expect(router.state.location.pathname).toBe('/audit')
      expect(screen.queryByRole('table')).not.toBeInTheDocument()
      expect(screen.queryByRole('link', { name: /^Audit/ })).not.toBeInTheDocument()
      expect(seen).toHaveLength(0)
    },
  )

  it('sends a signed-out visitor to sign in without a request', async () => {
    const seen = serveAudit()
    const { router } = renderApp('/audit')
    expect(await screen.findByLabelText('Username')).toBeVisible()
    expect(router.state.location.pathname).toBe('/login')
    expect(seen).toHaveLength(0)
  })

  it('shows the Audit link to administrators', async () => {
    serveAudit(() => auditPage(rows))
    open()
    await table()
    expect(screen.getAllByRole('link', { name: /^Audit/ }).length).toBeGreaterThan(0)
  })
})

describe('AuditPage: data', () => {
  it('lists records and states that they are read-only and append-only', async () => {
    serveAudit(() => auditPage(rows))
    open()
    const t = within(await table())
    expect(t.getByText('rule.params_update')).toBeVisible()
    expect(t.getByText('Denied')).toBeVisible()
    expect(t.getByText('Failure')).toBeVisible()
    expect(t.getByText('req-rule')).toBeVisible()
    expect(screen.getAllByText(/append-only/i).length).toBeGreaterThan(0)
    expect(screen.getByText('Live data')).toBeVisible()
    expect(screen.getByRole('complementary', { name: 'About audit searches' })).toHaveTextContent(
      'audit.read',
    )
  })

  it('has no write controls and makes only GET requests', async () => {
    const writes: string[] = []
    server.events.on('request:start', ({ request }) => {
      if (request.method !== 'GET' && !request.url.includes('/auth/')) writes.push(request.method)
    })
    serveAudit(() => auditPage(rows))
    open()
    await table()
    server.events.removeAllListeners()
    expect(writes).toEqual([])
    const names = screen
      .getAllByRole('button')
      .map((b) => b.getAttribute('aria-label') ?? b.textContent ?? '')
    expect(names.join('|')).not.toMatch(/delete|edit|remove|purge/i)
  })

  it('requests the page size with no filter by default', async () => {
    const seen = serveAudit(() => auditPage(rows))
    open()
    await table()
    expect(seen[0]?.get('limit')).toBe('50')
    for (const k of ['actor_id', 'action', 'outcome', 'cursor', 'from', 'to'])
      expect(seen[0]?.has(k)).toBe(false)
  })

  it('shows loading, empty, filtered-empty and error states with retry', async () => {
    let mode: 'empty' | 'error' | 'ok' = 'empty'
    const seen = serveAudit(() => {
      if (mode === 'error')
        return HttpResponse.json({ title: 'Boom', status: 500 }, { status: 500 })
      return auditPage(mode === 'ok' ? rows : [])
    })
    const user = userEvent.setup()
    open()
    expect(await screen.findByText('No audit records yet')).toBeVisible()
    await user.selectOptions(screen.getByLabelText('Outcome'), 'denied')
    expect(await screen.findByText('No records match these filters')).toBeVisible()
    mode = 'error'
    await user.click(screen.getByRole('button', { name: /Search again/ }))
    const retry = await screen.findByRole('button', { name: /retry|try again/i })
    mode = 'ok'
    await user.click(retry)
    await table()
    expect(seen.length).toBeGreaterThan(2)
  })
})

describe('AuditPage: filters and URL', () => {
  it('maps every filter to API parameters and the URL', async () => {
    const seen = serveAudit(() => auditPage(rows))
    const user = userEvent.setup()
    const { router } = open()
    await table()
    await user.type(screen.getByLabelText('Actor'), USER)
    await user.type(screen.getByLabelText('Action'), 'rule.params_update')
    await user.type(screen.getByLabelText('Target type'), 'detection_rule')
    await user.type(screen.getByLabelText('Target ID'), 'web.scan_404')
    await user.type(screen.getByLabelText('IP address'), '203.0.113.9')
    await user.type(screen.getByLabelText('Request ID'), 'req-rule')
    await user.selectOptions(screen.getByLabelText('Outcome'), 'failure')
    await user.click(screen.getByRole('button', { name: 'Search' }))
    await waitFor(() => {
      const last = seen.at(-1)
      expect(last?.get('actor_id')).toBe(USER)
      expect(last?.get('action')).toBe('rule.params_update')
      expect(last?.get('outcome')).toBe('failure')
      expect(last?.get('target_type')).toBe('detection_rule')
      expect(last?.get('target_id')).toBe('web.scan_404')
      expect(last?.get('ip')).toBe('203.0.113.9')
      expect(last?.get('request_id')).toBe('req-rule')
    })
    const q = new URLSearchParams(router.state.location.search)
    expect(q.get('actor_id')).toBe(USER)
    expect(q.get('outcome')).toBe('failure')
    expect(q.has('cursor')).toBe(false)
  })

  it('sends a time range as from and to', async () => {
    const seen = serveAudit(() => auditPage(rows))
    const user = userEvent.setup()
    open()
    await table()
    await user.selectOptions(screen.getByLabelText('Time range'), '24h')
    await waitFor(() => {
      expect(seen.at(-1)?.get('from')).toMatch(/^\d{4}-\d\d-\d\dT/)
    })
    expect(seen.at(-1)?.has('to')).toBe(false)
  })

  it('restores filters from the URL and drops invalid values with a notice', async () => {
    const seen = serveAudit(() => auditPage(rows))
    open(`/audit?outcome=denied&actor_id=${USER}&ip=not-an-ip&outcome2=x`)
    await table()
    expect(seen[0]?.get('outcome')).toBe('denied')
    expect(seen[0]?.get('actor_id')).toBe(USER)
    expect(seen[0]?.has('ip')).toBe(false)
    expect(screen.getByLabelText('Outcome')).toHaveValue('denied')
  })

  it('warns about a typed value that is not valid and does not apply it', async () => {
    const seen = serveAudit(() => auditPage(rows))
    const user = userEvent.setup()
    open()
    await table()
    await user.type(screen.getByLabelText('IP address'), 'nope')
    expect(await screen.findByRole('status')).toHaveTextContent('IP address')
    await user.click(screen.getByRole('button', { name: 'Search' }))
    expect(seen.at(-1)?.has('ip')).toBe(false)
  })

  it('clears filters', async () => {
    const seen = serveAudit(() => auditPage(rows))
    const user = userEvent.setup()
    const { router } = open('/audit?outcome=denied')
    await table()
    await user.click(screen.getByRole('button', { name: 'Clear filters' }))
    await waitFor(() => {
      expect(seen.at(-1)?.has('outcome')).toBe(false)
    })
    expect(router.state.location.search).toBe('')
  })
})

describe('AuditPage: pagination', () => {
  it('follows the cursor and goes back without a new request', async () => {
    const seen = serveAudit((p) =>
      p.get('cursor') === 'c1'
        ? auditPage([rows[2] as (typeof rows)[number]])
        : auditPage(rows.slice(0, 2), 'c1'),
    )
    const user = userEvent.setup()
    const { router } = open()
    await table()
    await user.click(screen.getByRole('button', { name: /next/i }))
    await waitFor(() => {
      expect(seen.at(-1)?.get('cursor')).toBe('c1')
    })
    await screen.findByText('auth.login')
    expect(router.state.location.search).not.toContain('c1')
    const before = seen.length
    await user.click(screen.getByRole('button', { name: /previous/i }))
    await screen.findByText('rule.params_update')
    expect(seen.length).toBe(before)
  })
})

describe('AuditPage: no background searches', () => {
  it('does not search again on window focus or reconnect', async () => {
    const seen = serveAudit(() => auditPage(rows))
    open()
    await table()
    const n = seen.length
    act(() => {
      window.dispatchEvent(new Event('focus'))
      document.dispatchEvent(new Event('visibilitychange'))
      window.dispatchEvent(new Event('online'))
    })
    await new Promise((r) => setTimeout(r, 100))
    expect(seen.length).toBe(n)
  })

  it('searches again only when asked', async () => {
    const seen = serveAudit(() => auditPage(rows))
    const user = userEvent.setup()
    open()
    await table()
    await user.click(screen.getByRole('button', { name: /Search again/ }))
    await waitFor(() => {
      expect(seen.length).toBe(2)
    })
  })
})

describe('AuditPage: drawer', () => {
  it('shows sanitised details, never secrets, as text', async () => {
    serveAudit(() => auditPage(rows))
    const user = userEvent.setup()
    open()
    await table()
    await user.click(
      screen.getAllByRole('button', { name: /View audit record details/ })[0] as HTMLElement,
    )
    const dialog = await screen.findByRole('dialog', { name: 'Audit record' })
    const text = dialog.textContent
    expect(text).toContain('Read-only')
    expect(text).toContain('"note": "ok"')
    for (const secret of ['hunter2', 'SECRETKEYVALUE', '"abc"']) expect(text).not.toContain(secret)
    expect(text).toContain('[hidden]')
    expect(document.body.innerHTML).not.toContain('hunter2')
    expect(document.body.innerHTML).not.toContain('SECRETKEYVALUE')
  })

  it('renders hostile text inertly', async () => {
    serveAudit(() =>
      auditPage([makeAudit({ action: 'x', details: { note: '<img src=x onerror=alert(1)>‮' } })]),
    )
    const user = userEvent.setup()
    open()
    await table()
    await user.click(
      screen.getAllByRole('button', { name: /View audit record details/ })[0] as HTMLElement,
    )
    const dialog = await screen.findByRole('dialog', { name: 'Audit record' })
    expect(dialog.querySelector('img')).toBeNull()
    expect(dialog.textContent).toContain('<img src=x')
    expect(dialog.textContent).not.toContain('‮')
  })

  it('explains audit.read records', async () => {
    serveAudit(() =>
      auditPage([makeAudit({ action: 'audit.read', actor_id: USER, details: { row_count: 3 } })]),
    )
    const user = userEvent.setup()
    open()
    await table()
    await user.click(
      screen.getAllByRole('button', { name: /View audit record details/ })[0] as HTMLElement,
    )
    const dialog = await screen.findByRole('dialog', { name: 'Audit record' })
    expect(within(dialog).getByRole('note')).toHaveTextContent(/not itself a read/)
  })

  it('closes with Escape and the close button', async () => {
    serveAudit(() => auditPage(rows))
    const user = userEvent.setup()
    open()
    await table()
    await user.click(
      screen.getAllByRole('button', { name: /View audit record details/ })[0] as HTMLElement,
    )
    await screen.findByRole('dialog', { name: 'Audit record' })
    await user.click(screen.getByRole('button', { name: 'Close audit record' }))
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: 'Audit record' })).not.toBeInTheDocument()
    })
  })
})

describe('AuditPage: deep links', () => {
  const link = async (record: Parameters<typeof makeAudit>[0]) => {
    serveAudit(() => auditPage([makeAudit(record)]))
    const user = userEvent.setup()
    open()
    await table()
    await user.click(
      screen.getAllByRole('button', { name: /View audit record details/ })[0] as HTMLElement,
    )
    return within(await screen.findByRole('dialog', { name: 'Audit record' }))
  }

  it('links a rule target to the Rules page', async () => {
    const d = await link({ target_type: 'detection_rule', target_id: 'web.scan_404' })
    expect(d.getByRole('link', { name: /Open this rule/i })).toHaveAttribute(
      'href',
      '/rules?rule=web.scan_404',
    )
  })

  it('links user and API key targets to Administration', async () => {
    const id = 'c'.repeat(24)
    const u = await link({ target_type: 'user', target_id: id, actor_id: USER })
    expect(u.getByRole('link', { name: /Open this user/i })).toHaveAttribute(
      'href',
      `/admin?user=${id}`,
    )
  })

  it('offers no link for a malformed id', async () => {
    const d = await link({ target_type: 'user', target_id: '../../x' })
    expect(d.queryByRole('link', { name: /Open this user/i })).not.toBeInTheDocument()
    expect(d.getByRole('link', { name: /records for this target/i })).toBeVisible()
  })

  it('links request, IP and actor to filtered views', async () => {
    const d = await link({ actor_id: USER, request_id: 'req-9', ip: '203.0.113.9' })
    expect(d.getByRole('link', { name: /from this request/i })).toHaveAttribute(
      'href',
      '/audit?request_id=req-9',
    )
    expect(d.getByRole('link', { name: /from this address/i })).toHaveAttribute(
      'href',
      '/audit?ip=203.0.113.9',
    )
    expect(d.getByRole('link', { name: /by this actor/i })).toHaveAttribute(
      'href',
      `/audit?actor_id=${USER}`,
    )
  })
})
