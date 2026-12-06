import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { Role } from '../../api/schemas/workflow'
import { renderApp } from '../../test/renderApp'
import { RULES, WEB_KEYS, ruleByKey, servePatch, serveRules } from '../../test/ruleFixtures'
import { server } from '../../test/server'
import { resetSession } from '../../test/workflowFixtures'

afterEach(() => {
  resetSession()
  vi.restoreAllMocks()
})

const open = (path = '/rules', role: Role = 'admin') => renderApp(path, { signedInAs: role })
const table = () => screen.findByRole('table', { name: 'Detection rules' })
const NOT_FOUND = 'web.not_found_scan'
const NOT_FOUND_NAME = 'Repeated 404 responses across many paths'

async function openRule(user: ReturnType<typeof userEvent.setup>, name: string) {
  await user.click(await screen.findByRole('button', { name: `View and manage rule: ${name}` }))
  return screen.findByRole('dialog')
}

const save = (dialog: HTMLElement) => within(dialog).getByRole('button', { name: 'Save settings' })

describe('RulesPage: list', () => {
  it('shows every rule with state, severity, lookback and ATT&CK mapping', async () => {
    serveRules()
    open('/rules', 'viewer')
    const t = await table()
    expect(within(t).getAllByRole('row')).toHaveLength(RULES.length + 1)
    const row = within(t).getByText(NOT_FOUND_NAME).closest('tr') as HTMLElement
    const cells = within(row)
    expect(cells.getByText('Enabled')).toBeVisible()
    expect(cells.getByText('Low')).toBeVisible()
    expect(cells.getByText('High')).toBeVisible()
    expect(cells.getByText('5 min')).toBeVisible()
    const slow = within(t).getByText('Low-and-slow brute force').closest('tr') as HTMLElement
    expect(within(slow).getByText('Disabled')).toBeVisible()
    expect(within(t).getAllByText('Not mapped').length).toBeGreaterThan(0)
  })

  it('marks exactly the three web rules as provisional', async () => {
    serveRules()
    open('/rules', 'viewer')
    const t = await table()
    expect(within(t).getAllByText('Provisional thresholds')).toHaveLength(3)
    for (const key of WEB_KEYS) {
      const row = within(t).getByText(key).closest('tr') as HTMLElement
      expect(within(row).getByText('Provisional thresholds')).toBeVisible()
    }
  })

  it('shows an error with a working retry', async () => {
    let calls = 0
    server.use(
      http.get('*/api/v1/rules', () => {
        calls += 1
        return calls === 1
          ? HttpResponse.json({ title: 'Internal Server Error', status: 500 }, { status: 500 })
          : HttpResponse.json({ items: RULES })
      }),
    )
    const user = userEvent.setup()
    open('/rules', 'viewer')
    const retry = await screen.findByRole('button', { name: /try again|retry/i })
    await user.click(retry)
    expect(await table()).toBeVisible()
  })

  it('says so when there are no rules', async () => {
    serveRules([])
    open('/rules', 'viewer')
    expect(await screen.findByText('No rules')).toBeVisible()
  })

  it('does not label the page as sample data', async () => {
    serveRules()
    open('/rules', 'viewer')
    await table()
    expect(screen.queryByText('Sample data')).toBeNull()
  })
})

describe.each(['viewer', 'analyst'] as const)('RulesPage: %s is read-only', (role) => {
  it('offers no way to change a rule, and shows the parameters and their limits', async () => {
    serveRules()
    const calls = servePatch([])
    const user = userEvent.setup()
    open('/rules', role)
    const dialog = await openRule(user, NOT_FOUND_NAME)
    const d = within(dialog)
    expect(d.queryByRole('button', { name: /disable|enable|save|restore|add level/i })).toBeNull()
    expect(d.queryByRole('textbox')).toBeNull()
    expect(d.queryByRole('form')).toBeNull()
    expect(d.getByText('Only administrators can change rules.')).toBeVisible()
    expect(d.getByText('Min distinct paths')).toBeVisible()
    expect(d.getAllByText(/Allowed: 2 to 10,000/).length).toBeGreaterThan(0)
    expect(calls).toHaveLength(0)
  })

  it('still sees the provisional warning', async () => {
    serveRules()
    const user = userEvent.setup()
    open('/rules', role)
    const dialog = await openRule(user, NOT_FOUND_NAME)
    expect(within(dialog).getByRole('note')).toHaveTextContent(/provisional/i)
  })
})

describe('RulesPage: admin form', () => {
  it('is generated from params_schema: a changed bound changes the form', async () => {
    const rules = structuredClone(RULES)
    const rule = rules.find((r) => r.key === NOT_FOUND)
    const props = rule?.params_schema['properties'] as Record<string, Record<string, unknown>>
    props['min_distinct_paths'] = { ...props['min_distinct_paths'], minimum: 7, maximum: 9 }
    serveRules(rules)
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    expect(within(dialog).getByText(/Allowed: 7 to 9\./)).toBeVisible()
    const field = within(dialog).getByLabelText('Min distinct paths')
    await user.clear(field)
    await user.type(field, '12')
    await user.click(save(dialog))
    expect(await within(dialog).findByText('Must be 7 to 9.')).toBeVisible()
  })

  it('renders each kind of parameter the backend uses', async () => {
    serveRules()
    const user = userEvent.setup()
    open()
    let dialog = await openRule(user, 'Suspicious web requests')
    for (const name of ['traversal', 'sensitive file', 'probe path', 'scanner agent']) {
      expect(within(dialog).getByRole('checkbox', { name })).toBeChecked()
    }
    expect(within(dialog).getByLabelText('Level 1: at least this many')).toBeVisible()
    await user.keyboard('{Escape}')
    dialog = await openRule(user, 'Successful login after repeated failures')
    expect(
      within(dialog).getByRole('checkbox', { name: 'Require same username' }),
    ).not.toBeChecked()
    await user.keyboard('{Escape}')
    dialog = await openRule(user, 'High-volume security events')
    expect(within(dialog).getByLabelText('Min event severity')).toHaveValue('info')
  })

  it('shows the default next to the field, and the duration a seconds value equals', async () => {
    serveRules()
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    expect(within(dialog).getAllByText(/Default: 300 \(5 min\)/).length).toBeGreaterThan(0)
    const field = within(dialog).getByLabelText('Window seconds')
    await user.clear(field)
    await user.type(field, '3600')
    expect(within(dialog).getByText(/Equals 1 h\./)).toBeVisible()
  })

  it('shows validation messages and sends nothing while a value is invalid', async () => {
    const rules = serveRules()
    const calls = servePatch(rules)
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    const field = within(dialog).getByLabelText('Min distinct paths')
    await user.clear(field)
    await user.type(field, '1')
    await user.click(save(dialog))
    const message = await within(dialog).findByText('Must be 2 to 10,000.')
    expect(message).toBeVisible()
    expect(field).toHaveAttribute('aria-invalid', 'true')
    expect(field.getAttribute('aria-describedby')).toContain(message.id)
    expect(within(dialog).getByRole('alert')).toHaveTextContent(/Fix the highlighted/)
    expect(calls).toHaveLength(0)
    await user.clear(field)
    await user.type(field, 'abc')
    await user.click(save(dialog))
    expect(await within(dialog).findByText('Enter a whole number.')).toBeVisible()
    expect(calls).toHaveLength(0)
  })

  it('validates the severity tiers', async () => {
    const rules = serveRules()
    const calls = servePatch(rules)
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    const second = within(dialog).getByLabelText('Level 2: at least this many')
    await user.clear(second)
    await user.type(second, '5')
    await user.click(save(dialog))
    expect(await within(dialog).findByText(/higher count and a higher severity/)).toBeVisible()
    expect(calls).toHaveLength(0)
  })

  it('adds and removes tiers within the limits the schema gives', async () => {
    serveRules()
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    const d = within(dialog)
    for (let i = 0; i < 4; i += 1) await user.click(d.getByRole('button', { name: 'Add level' }))
    expect(d.getAllByLabelText(/Level \d severity/)).toHaveLength(6)
    expect(d.getByRole('button', { name: 'Add level' })).toBeDisabled()
    for (let i = 0; i < 5; i += 1) {
      await user.click(d.getAllByRole('button', { name: /^Remove level/ })[0] as HTMLElement)
    }
    expect(d.getAllByLabelText(/Level \d severity/)).toHaveLength(1)
    expect(d.getByRole('button', { name: 'Remove level 1' })).toBeDisabled()
  })

  it('keeps Save off until something changes', async () => {
    serveRules()
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    expect(save(dialog)).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Min distinct paths'), '0')
    expect(save(dialog)).toBeEnabled()
  })
})

describe('RulesPage: saving', () => {
  it('sends only the changed parameter and confirms with the audit note', async () => {
    const rules = serveRules()
    const calls = servePatch(rules)
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    const field = within(dialog).getByLabelText('Min distinct paths')
    await user.clear(field)
    await user.type(field, '25')
    await user.click(save(dialog))
    expect(
      await within(dialog).findByText(/Settings saved\. Recorded in the audit log\./),
    ).toBeVisible()
    expect(calls).toEqual([{ key: NOT_FOUND, body: { params: { min_distinct_paths: 25 } } }])
    expect(within(dialog).getByLabelText('Min distinct paths')).toHaveValue('25')
    expect(save(dialog)).toBeDisabled()
    expect(within(dialog).getByText(/Last changed 6 Dec 2026, 12:00 UTC/)).toBeVisible()
  })

  it('updates the list behind the drawer', async () => {
    const rules = serveRules()
    servePatch(rules)
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, 'Low-and-slow brute force')
    await user.click(within(dialog).getByRole('button', { name: 'Enable rule' }))
    await within(dialog).findByText(/Rule enabled\. Recorded in the audit log\./)
    await user.click(within(dialog).getByRole('button', { name: 'Close rule details' }))
    const opener = await screen.findByRole('button', {
      name: 'View and manage rule: Low-and-slow brute force',
    })
    const row = opener.closest('tr') as HTMLElement
    expect(within(row).getByText('Enabled')).toBeVisible()
  })

  it('sends tiers in the backend’s own field names', async () => {
    const rules = serveRules()
    const calls = servePatch(rules)
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    const second = within(dialog).getByLabelText('Level 2: at least this many')
    await user.clear(second)
    await user.type(second, '70')
    await user.click(save(dialog))
    await waitFor(() => {
      expect(calls).toHaveLength(1)
    })
    const sent = calls[0]?.body.params?.['severity'] as { tiers: Record<string, unknown>[] }
    expect(sent.tiers).toHaveLength(3)
    expect(sent.tiers[1]).toEqual({ min_count: 70, severity: 'medium' })
    expect(Object.keys(sent)).toEqual(['tiers'])
  })

  it('shows the server’s refusal, keeps the edit, and does not claim success', async () => {
    const rules = serveRules()
    servePatch(rules, {
      refuse: { status: 422, detail: 'Invalid params: min_distinct_paths: Input should be >= 2' },
    })
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    const field = within(dialog).getByLabelText('Min distinct paths')
    await user.clear(field)
    await user.type(field, '25')
    await user.click(save(dialog))
    const alert = await within(dialog).findByText(/Not saved\./)
    expect(alert.closest('[role="alert"]')).toHaveTextContent(/Nothing was changed/)
    expect(within(dialog).queryByText(/Recorded in the audit log\./)).toBeNull()
    expect(within(dialog).getByLabelText('Min distinct paths')).toHaveValue('25')
    expect(save(dialog)).toBeEnabled()
  })

  it.each([
    [403, 'Forbidden'],
    [500, 'Internal Server Error'],
  ])('a %s answer is a failed save, not a success', async (status, title) => {
    const rules = serveRules()
    servePatch(rules, { refuse: { status, detail: title } })
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    await user.type(within(dialog).getByLabelText('Min distinct paths'), '1')
    await user.click(save(dialog))
    expect(await within(dialog).findByText(/Not saved\./)).toBeVisible()
    expect(within(dialog).queryByText(/Settings saved/)).toBeNull()
  })

  it('a network failure leaves the form as it was', async () => {
    serveRules()
    server.use(http.patch('*/api/v1/rules/:key', () => HttpResponse.error()))
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    await user.type(within(dialog).getByLabelText('Min distinct paths'), '1')
    await user.click(save(dialog))
    expect(await within(dialog).findByText(/Not saved\./)).toBeVisible()
    expect(within(dialog).getByLabelText('Min distinct paths')).toHaveValue('101')
  })

  it('Restore defaults only fills the form; nothing is sent until Save', async () => {
    const rules = serveRules()
    const stored = rules.find((r) => r.key === NOT_FOUND)
    if (stored) stored.params['min_distinct_paths'] = 40
    const calls = servePatch(rules)
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    expect(within(dialog).getByLabelText('Min distinct paths')).toHaveValue('40')
    await user.click(within(dialog).getByRole('button', { name: 'Restore defaults' }))
    expect(within(dialog).getByLabelText('Min distinct paths')).toHaveValue('10')
    expect(calls).toHaveLength(0)
    await user.click(save(dialog))
    await waitFor(() => {
      expect(calls).toEqual([{ key: NOT_FOUND, body: { params: { min_distinct_paths: 10 } } }])
    })
  })

  it('Discard changes returns to the saved values', async () => {
    serveRules()
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    await user.type(within(dialog).getByLabelText('Min distinct paths'), '9')
    await user.click(within(dialog).getByRole('button', { name: 'Discard changes' }))
    expect(within(dialog).getByLabelText('Min distinct paths')).toHaveValue('10')
  })
})

describe('RulesPage: enabling and disabling', () => {
  it('asks before disabling, and disables only on confirmation', async () => {
    const rules = serveRules()
    const calls = servePatch(rules)
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    await user.click(within(dialog).getByRole('button', { name: 'Disable rule' }))
    expect(calls).toHaveLength(0)
    const confirm = within(dialog).getByRole('alertdialog')
    expect(confirm).toHaveTextContent(/No alerts will be raised/)
    await user.click(within(confirm).getByRole('button', { name: /Disable Repeated 404/ }))
    expect(
      await within(dialog).findByText(/Rule disabled\. Recorded in the audit log\./),
    ).toBeVisible()
    expect(calls).toEqual([{ key: NOT_FOUND, body: { enabled: false } }])
    expect(within(dialog).getByRole('button', { name: 'Enable rule' })).toBeVisible()
  })

  it('Keep enabled cancels without a request', async () => {
    const rules = serveRules()
    const calls = servePatch(rules)
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    await user.click(within(dialog).getByRole('button', { name: 'Disable rule' }))
    await user.click(within(dialog).getByRole('button', { name: 'Keep enabled' }))
    expect(within(dialog).queryByRole('alertdialog')).toBeNull()
    expect(calls).toHaveLength(0)
  })

  it('enabling a rule needs no confirmation', async () => {
    const rules = serveRules()
    const calls = servePatch(rules)
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, 'Low-and-slow brute force')
    await user.click(within(dialog).getByRole('button', { name: 'Enable rule' }))
    await waitFor(() => {
      expect(calls).toEqual([{ key: 'auth.slow_brute_force', body: { enabled: true } }])
    })
  })

  it('a refused disable leaves the rule shown as enabled', async () => {
    const rules = serveRules()
    servePatch(rules, { refuse: { status: 500, detail: 'boom' } })
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, NOT_FOUND_NAME)
    await user.click(within(dialog).getByRole('button', { name: 'Disable rule' }))
    await user.click(within(dialog).getByRole('button', { name: /Disable Repeated 404/ }))
    expect(await within(dialog).findByText(/Not saved\./)).toBeVisible()
    expect(within(dialog).getByRole('button', { name: 'Disable rule' })).toBeVisible()
  })
})

describe('RulesPage: provisional warning and the drawer', () => {
  it.each(WEB_KEYS)('%s shows the warning in its details', async (key) => {
    serveRules()
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, ruleByKey(key).name)
    const note = within(dialog).getByRole('note')
    expect(note).toHaveTextContent(/provisional/i)
    expect(note).toHaveTextContent(/synthetic traffic/i)
  })

  it('a non-web rule has no such warning', async () => {
    serveRules()
    const user = userEvent.setup()
    open()
    const dialog = await openRule(user, 'Potential brute-force attack')
    expect(within(dialog).queryByRole('note')).toBeNull()
  })

  it('opens from the URL', async () => {
    serveRules()
    open(`/rules?rule=${NOT_FOUND}`, 'viewer')
    expect(await screen.findByRole('dialog')).toHaveTextContent('Repeated 404 responses')
  })

  it('shows no drawer for a key in the URL that is not a rule', async () => {
    serveRules()
    open('/rules?rule=%3Cscript%3E', 'viewer')
    await table()
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('closing the drawer removes the rule from the URL and returns focus', async () => {
    serveRules()
    const user = userEvent.setup()
    const { router } = open()
    const opener = await screen.findByRole('button', {
      name: 'View and manage rule: Potential brute-force attack',
    })
    await user.click(opener)
    await screen.findByRole('dialog')
    expect(router.state.location.search).toBe('?rule=auth.brute_force')
    await user.keyboard('{Escape}')
    await waitFor(() => {
      expect(router.state.location.search).toBe('')
    })
    expect(opener).toHaveFocus()
  })

  it('shows the ATT&CK mapping, or the reason there is none', async () => {
    serveRules()
    const user = userEvent.setup()
    open('/rules', 'viewer')
    let dialog = await openRule(user, 'Potential brute-force attack')
    expect(within(dialog).getByText('T1110')).toBeVisible()
    await user.keyboard('{Escape}')
    dialog = await openRule(user, 'High-volume security events')
    expect(within(dialog).getByText(/Event volume alone is not adversary behaviour/)).toBeVisible()
  })

  it('renders rule text as text, never markup', async () => {
    const rules = serveRules()
    const first = rules[0]
    if (!first) throw new Error('no fixture')
    first.name = '<img src=x onerror=window.__xss=1>'
    first.description = '<script>window.__xss=1</script>'
    const user = userEvent.setup()
    open('/rules', 'viewer')
    await table()
    await user.click(screen.getByRole('button', { name: /View and manage rule: <img/ }))
    const dialog = await screen.findByRole('dialog')
    expect(dialog.querySelector('img, script')).toBeNull()
    expect((window as unknown as { __xss?: number }).__xss).toBeUndefined()
  })
})
