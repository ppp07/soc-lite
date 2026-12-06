import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { Role } from '../../api/schemas/workflow'
import { hex, makeKey, makeSource, SECRET, serveAdminApi } from '../../test/adminFixtures'
import { renderApp } from '../../test/renderApp'
import { server } from '../../test/server'
import { resetSession } from '../../test/workflowFixtures'
import { KEY_IDLE_MS } from './useIssuedKey'

afterEach(() => {
  resetSession()
  vi.useRealTimers()
  vi.restoreAllMocks()
  localStorage.clear()
  sessionStorage.clear()
})

const open = (path = '/sources', role: Role = 'admin') => renderApp(path, { signedInAs: role })
const table = () => screen.findByRole('table', { name: 'Registered log sources' })

async function openSource(user: ReturnType<typeof userEvent.setup>, name = 'edge-web-01') {
  await user.click(await screen.findByRole('button', { name: `View and manage source: ${name}` }))
  return screen.findByRole('dialog', { name: name })
}

async function issue(user: ReturnType<typeof userEvent.setup>, drawer: HTMLElement) {
  await user.type(within(drawer).getByLabelText('New key name'), 'collector-1')
  await user.click(within(drawer).getByRole('button', { name: 'Issue key' }))
  return screen.findByRole('dialog', { name: 'New API key' })
}

describe('Sources: access by role', () => {
  it('turns a viewer away without asking the API for sources', async () => {
    let asked = 0
    server.use(
      http.get('*/api/v1/sources', () => {
        asked += 1
        return HttpResponse.json({ items: [] })
      }),
    )
    open('/sources', 'viewer')
    expect(await screen.findByText('Analysts and administrators only')).toBeVisible()
    expect(asked).toBe(0)
  })

  it('does not list Sources in the navigation for a viewer, but does for an analyst', async () => {
    serveAdminApi({})
    const { unmount } = open('/rules', 'viewer')
    await screen.findByRole('heading', { level: 1, name: 'Rules' })
    expect(screen.queryByRole('link', { name: /Sources/ })).toBeNull()
    unmount()
    resetSession()
    open('/rules', 'analyst')
    await screen.findByRole('heading', { level: 1, name: 'Rules' })
    expect(screen.getByRole('link', { name: /Sources/ })).toBeVisible()
  })

  it('lets an analyst read everything and offers no way to change anything', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open('/sources', 'analyst')
    await table()
    expect(screen.queryByRole('button', { name: 'New source' })).toBeNull()
    const drawer = await openSource(user)
    const d = within(drawer)
    expect(d.getByText('Only administrators can change sources.')).toBeVisible()
    expect(
      d.queryByRole('button', { name: /disable|enable|issue|rotate|revoke|save|add nginx/i }),
    ).toBeNull()
    expect(d.queryByRole('textbox')).toBeNull()
    expect(d.getByText(/test_key_prefix_placeholder/)).toBeVisible() // the prefix is visible; never the value
    expect(api.calls).toHaveLength(0)
  })

  it('gives an administrator the controls', async () => {
    serveAdminApi({})
    const user = userEvent.setup()
    open()
    await table()
    expect(screen.getByRole('button', { name: 'New source' })).toBeVisible()
    const drawer = await openSource(user)
    expect(within(drawer).getByRole('button', { name: 'Disable source' })).toBeVisible()
    expect(within(drawer).getByRole('button', { name: 'Issue key' })).toBeVisible()
  })
})

describe('Sources: list', () => {
  it('shows name, type, status, allowed applications and health', async () => {
    serveAdminApi({
      sources: [
        makeSource(),
        makeSource({
          id: hex(101),
          name: 'web-nginx',
          allowed_apps: ['nginx'],
          status: 'disabled',
          last_seen_at: null,
          last_error: 'rejected_events',
          stats: {
            batches: 0,
            accepted: 0,
            duplicates: 0,
            rejected: 4,
            failed: 0,
            rate_limited: 0,
          },
          keys: [],
        }),
        makeSource({ id: hex(102), name: 'open-source', allowed_apps: [], keys: [] }),
      ],
    })
    open('/sources', 'analyst')
    const t = await table()
    const nginx = within(t).getByText('web-nginx').closest('tr') as HTMLElement
    expect(within(nginx).getByText('Disabled')).toBeVisible()
    expect(within(nginx).getByText('nginx')).toBeVisible()
    expect(within(nginx).getByText('rejected_events')).toBeVisible()
    expect(within(nginx).getByText('Never')).toBeVisible()
    const edge = within(t).getByText('edge-web-01').closest('tr') as HTMLElement
    expect(within(edge).getByText('Active')).toBeVisible()
    expect(within(edge).getByText('1,500')).toBeVisible()
    const any = within(t).getByText('open-source').closest('tr') as HTMLElement
    expect(within(any).getByText('Any application')).toBeVisible()
  })

  it('makes the nginx allowed_apps requirement visible', async () => {
    serveAdminApi({})
    const user = userEvent.setup()
    open('/sources', 'analyst')
    await table()
    expect(screen.getByRole('complementary', { name: 'Collecting nginx logs' })).toHaveTextContent(
      /must include nginx/,
    )
    const drawer = await openSource(user)
    expect(within(drawer).getByText(/nginx is not allowed/)).toBeVisible()
  })

  it('shows an error with a retry, and the empty state', async () => {
    let calls = 0
    server.use(
      http.get('*/api/v1/sources', () => {
        calls += 1
        return calls === 1
          ? HttpResponse.json({ title: 'Internal Server Error', status: 500 }, { status: 500 })
          : HttpResponse.json({ items: [] })
      }),
    )
    const user = userEvent.setup()
    open()
    await user.click(await screen.findByRole('button', { name: /try again|retry/i }))
    expect(await screen.findByText('No sources yet')).toBeVisible()
  })

  it('shows no drawer for a source id in the URL that is not an id', async () => {
    serveAdminApi({})
    open('/sources?source=%3Cscript%3E', 'analyst')
    await table()
    expect(screen.queryByRole('dialog')).toBeNull()
  })
})

describe('Sources: creating and editing', () => {
  it('validates before sending, and shows the server’s refusal', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open()
    await user.click(await screen.findByRole('button', { name: 'New source' }))
    const dialog = await screen.findByRole('dialog', { name: 'New source' })
    await user.type(within(dialog).getByLabelText('Name'), 'x')
    await user.type(within(dialog).getByLabelText('Allowed applications'), 'Bad App!')
    await user.click(within(dialog).getByRole('button', { name: 'Create source' }))
    expect(await within(dialog).findByText(/Use 2 to 63 lower-case/)).toBeVisible()
    expect(within(dialog).getByText(/Not a valid application name/)).toBeVisible()
    expect(api.calls).toHaveLength(0)

    const name = within(dialog).getByLabelText('Name')
    await user.clear(name)
    await user.type(name, 'edge-web-01') // already exists
    const apps = within(dialog).getByLabelText('Allowed applications')
    await user.clear(apps)
    await user.click(within(dialog).getByRole('button', { name: 'Create source' }))
    expect(await within(dialog).findByText(/Not created\./)).toBeVisible()
    expect(within(dialog).getByText(/already exists/)).toBeVisible()
    expect(within(dialog).getByLabelText('Name')).toHaveValue('edge-web-01')
  })

  it('creates a source with normalised applications and opens it', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    const { router } = open()
    await user.click(await screen.findByRole('button', { name: 'New source' }))
    const dialog = await screen.findByRole('dialog', { name: 'New source' })
    await user.type(within(dialog).getByLabelText('Name'), 'web-02')
    await user.type(within(dialog).getByLabelText('Allowed applications'), 'NGINX, sshd nginx')
    await user.click(within(dialog).getByRole('button', { name: 'Create source' }))
    await waitFor(() => {
      expect(api.calls).toHaveLength(1)
    })
    expect(api.calls[0]?.body).toEqual({
      name: 'web-02',
      kind: 'generic_http',
      description: '',
      allowed_apps: ['nginx', 'sshd'],
    })
    expect(await screen.findByRole('dialog', { name: 'web-02' })).toBeVisible()
    expect(router.state.location.search).toBe(`?source=${hex(102)}`)
  })

  it('sends only what changed when editing, and can add nginx in one click', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    const save = within(drawer).getByRole('button', { name: 'Save changes' })
    expect(save).toBeDisabled()
    await user.click(within(drawer).getByRole('button', { name: 'Add nginx' }))
    expect(within(drawer).getByRole('textbox', { name: 'Allowed applications' })).toHaveValue(
      'sshd, nginx',
    )
    await user.click(save)
    expect(await within(drawer).findByText(/Saved\. Recorded in the audit log\./)).toBeVisible()
    expect(api.calls).toEqual([
      { method: 'PATCH', path: `/sources/${hex(100)}`, body: { allowed_apps: ['sshd', 'nginx'] } },
    ])
    expect(await within(drawer).findByText(/nginx is allowed/)).toBeVisible()
  })

  it('refuses an invalid application locally and a server error leaves the edit', async () => {
    serveAdminApi({})
    server.use(
      http.patch('*/api/v1/sources/:id', () =>
        HttpResponse.json({ title: 'Internal Server Error', status: 500 }, { status: 500 }),
      ),
    )
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    const field = within(drawer).getByRole('textbox', { name: 'Allowed applications' })
    await user.clear(field)
    await user.type(field, 'UPPER CASE!')
    await user.click(within(drawer).getByRole('button', { name: 'Save changes' }))
    expect(await within(drawer).findByText(/Not a valid application name/)).toBeVisible()
    await user.clear(field)
    await user.type(field, 'nginx')
    await user.click(within(drawer).getByRole('button', { name: 'Save changes' }))
    expect(await within(drawer).findByText(/Not saved\./)).toBeVisible()
    expect(field).toHaveValue('nginx')
    expect(within(drawer).queryByText(/Recorded in the audit log/)).toBeNull()
  })

  it('asks before disabling a source, then disables it', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    await user.click(within(drawer).getByRole('button', { name: 'Disable source' }))
    expect(api.calls).toHaveLength(0)
    await user.click(within(drawer).getByRole('button', { name: /^Disable edge-web-01/ }))
    await waitFor(() => {
      expect(api.calls).toEqual([
        { method: 'PATCH', path: `/sources/${hex(100)}`, body: { status: 'disabled' } },
      ])
    })
    expect(await within(drawer).findByRole('button', { name: 'Enable source' })).toBeVisible()
    // A disabled source can't be given keys.
    expect(within(drawer).getByRole('button', { name: 'Issue key' })).toBeDisabled()
  })
})

describe('Sources: API keys and the one-time display', () => {
  it('shows a new key once, in a dialog, and never lists it afterwards', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    const dialog = await issue(user, drawer)
    expect(api.calls.at(-1)).toEqual({
      method: 'POST',
      path: `/sources/${hex(100)}/keys`,
      body: { name: 'collector-1' },
    })
    expect(within(dialog).getByLabelText('API key')).toHaveValue(SECRET)
    expect(within(dialog).getByRole('note')).toHaveTextContent(/only time the key is shown/)
    // Done after saving: the key is gone from the whole document.
    await user.click(within(dialog).getByRole('checkbox', { name: /stored this key/ }))
    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: 'New API key' })).toBeNull()
    })
    expect(document.body.innerHTML).not.toContain(SECRET)
    // The listing shows the new key by its prefix only.
    expect(await within(drawer).findByText('collector-1')).toBeVisible()
    expect(document.body.textContent).not.toContain(SECRET)
  })

  it('keeps the key out of the URL, storage, query cache, mutation cache, title and console', async () => {
    serveAdminApi({})
    const consoles = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => undefined),
    )
    const user = userEvent.setup()
    const { router, queryClient } = open()
    const drawer = await openSource(user)
    const dialog = await issue(user, drawer)
    expect(within(dialog).getByLabelText('API key')).toHaveValue(SECRET)

    expect(router.state.location.pathname + router.state.location.search).not.toContain(SECRET)
    expect(router.state.location.hash).not.toContain(SECRET)
    expect(window.location.href).not.toContain(SECRET)
    expect(JSON.stringify({ ...localStorage })).not.toContain(SECRET)
    expect(JSON.stringify({ ...sessionStorage })).not.toContain(SECRET)
    const queries = queryClient
      .getQueryCache()
      .getAll()
      .map((q) => JSON.stringify([q.queryKey, q.state.data]))
    expect(queries.join('\n')).not.toContain(SECRET)
    const mutations = queryClient
      .getMutationCache()
      .getAll()
      .map((m) => JSON.stringify([m.state.variables, m.state.data]))
    expect(mutations.join('\n')).not.toContain(SECRET)
    expect(document.title).not.toContain(SECRET)
    for (const spy of consoles) expect(JSON.stringify(spy.mock.calls)).not.toContain(SECRET)
    // Not in any attribute other than the one field's value, and not in a live region.
    const holders = [...document.body.querySelectorAll('*')].filter((el) =>
      [...el.attributes].some((a) => a.value.includes(SECRET)),
    )
    expect(holders.map((el) => el.id)).toEqual(['issued-key-value'])
    expect(
      document.querySelector('[aria-live], [role="status"], [role="alert"]')?.textContent ?? '',
    ).not.toContain(SECRET)
  })

  it('asks before closing a key that was neither copied nor confirmed, and keeps it if you go back', async () => {
    serveAdminApi({})
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    const dialog = await issue(user, drawer)
    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    const confirm = within(dialog).getByRole('alertdialog')
    expect(confirm).toHaveTextContent(/cannot be shown again/)
    expect(within(dialog).getByLabelText('API key')).toHaveValue(SECRET)
    await user.click(within(confirm).getByRole('button', { name: 'Go back to the key' }))
    expect(within(dialog).getByLabelText('API key')).toHaveValue(SECRET)
    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    await user.click(
      within(within(dialog).getByRole('alertdialog')).getByRole('button', {
        name: 'Close without the key',
      }),
    )
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: 'New API key' })).toBeNull()
    })
    expect(document.body.innerHTML).not.toContain(SECRET)
  })

  it('returns focus to the key-name field when the key dialog closes', async () => {
    serveAdminApi({})
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    const dialog = await issue(user, drawer)
    await user.click(within(dialog).getByRole('checkbox', { name: /stored this key/ }))
    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    await waitFor(() => {
      expect(within(drawer).getByLabelText('New key name')).toHaveFocus()
    })
  })

  it('treats Escape like Close: it asks first', async () => {
    serveAdminApi({})
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    const dialog = await issue(user, drawer)
    await user.keyboard('{Escape}')
    expect(await within(dialog).findByRole('alertdialog')).toBeVisible()
    expect(within(dialog).getByLabelText('API key')).toHaveValue(SECRET)
  })

  it('closes without asking once the key was copied', async () => {
    serveAdminApi({})
    const write = vi.fn().mockResolvedValue(undefined)
    const user = userEvent.setup()
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: write },
      configurable: true,
    })
    open()
    const drawer = await openSource(user)
    const dialog = await issue(user, drawer)
    await user.click(within(dialog).getByRole('button', { name: 'Copy key' }))
    expect(write).toHaveBeenCalledWith(SECRET)
    expect(await within(dialog).findByRole('button', { name: 'Copied' })).toBeVisible()
    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: 'New API key' })).toBeNull()
    })
  })

  it('clears the key after 2 minutes without activity, and says so', async () => {
    serveAdminApi({})
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    open()
    const drawer = await openSource(user)
    await issue(user, drawer)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(KEY_IDLE_MS - 1000)
    })
    expect(screen.getByLabelText('API key')).toHaveValue(SECRET)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1500)
    })
    expect(screen.queryByRole('dialog', { name: 'New API key' })).toBeNull()
    expect(document.body.innerHTML).not.toContain(SECRET)
    expect(screen.getByRole('status')).toHaveTextContent(/cleared after 2 minutes of inactivity/)
  })

  it('restarts the idle timer when the user is active in the dialog', async () => {
    serveAdminApi({})
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    open()
    const drawer = await openSource(user)
    const dialog = await issue(user, drawer)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(KEY_IDLE_MS - 5000)
    })
    act(() => {
      dialog.dispatchEvent(new PointerEvent('pointermove', { bubbles: true }))
    })
    await act(async () => {
      await vi.advanceTimersByTimeAsync(KEY_IDLE_MS - 5000)
    })
    expect(screen.getByLabelText('API key')).toHaveValue(SECRET)
  })

  it('clears the key when the user signs out', async () => {
    serveAdminApi({})
    const user = userEvent.setup()
    open()
    server.use(http.post('*/api/v1/auth/logout', () => new HttpResponse(null, { status: 204 })))
    const drawer = await openSource(user)
    await issue(user, drawer)
    // The app's own sign-out button sits behind the modal; clicking it directly is what a
    // sign-out from another tab or an expired session amounts to for this page.
    act(() => {
      screen.getByRole('button', { name: 'Sign out', hidden: true }).click()
    })
    await waitFor(() => {
      expect(document.body.innerHTML).not.toContain(SECRET)
    })
  })

  it('clears the key on navigation', async () => {
    serveAdminApi({})
    const user = userEvent.setup()
    const { router } = open()
    const drawer = await openSource(user)
    await issue(user, drawer)
    await act(async () => {
      await router.navigate('/rules')
    })
    expect(document.body.innerHTML).not.toContain(SECRET)
    await act(async () => {
      await router.navigate(-1)
    })
    expect(document.body.innerHTML).not.toContain(SECRET)
  })

  it('a refused issue shows the reason and no key', async () => {
    serveAdminApi({ sources: [makeSource()] })
    server.use(
      http.post('*/api/v1/sources/:id/keys', () =>
        HttpResponse.json(
          {
            type: 'about:blank',
            title: 'Conflict',
            status: 409,
            detail: 'Cannot issue a key for a disabled source.',
          },
          { status: 409 },
        ),
      ),
    )
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    await user.type(within(drawer).getByLabelText('New key name'), 'collector-1')
    await user.click(within(drawer).getByRole('button', { name: 'Issue key' }))
    expect(await within(drawer).findByText(/No key was issued\./)).toBeVisible()
    expect(screen.queryByRole('dialog', { name: 'New API key' })).toBeNull()
  })

  it('validates the key name before sending', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    await user.type(within(drawer).getByLabelText('New key name'), 'bad/name!')
    await user.click(within(drawer).getByRole('button', { name: 'Issue key' }))
    expect(await within(drawer).findByText(/Name the key with letters/)).toBeVisible()
    expect(api.calls).toHaveLength(0)
  })

  it('rotates a key with a bounded grace period and shows the replacement once', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    await user.click(within(drawer).getByRole('button', { name: 'Rotate key edge-collector' }))
    const grace = within(drawer).getByLabelText('Grace period (hours)')
    await user.clear(grace)
    await user.type(grace, '999')
    expect(within(drawer).getByRole('button', { name: 'Issue replacement key' })).toBeDisabled()
    await user.clear(grace)
    await user.type(grace, '12')
    await user.click(within(drawer).getByRole('button', { name: 'Issue replacement key' }))
    const dialog = await screen.findByRole('dialog', { name: 'New API key' })
    expect(within(dialog).getByLabelText('API key')).toHaveValue(SECRET)
    expect(api.calls.at(-1)?.body).toEqual({ grace_hours: 12 })
  })

  it('revokes a key only after confirmation, and shows it as revoked', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    await user.click(within(drawer).getByRole('button', { name: 'Revoke key edge-collector' }))
    expect(api.calls).toHaveLength(0)
    await user.click(within(drawer).getByRole('button', { name: 'Revoke edge-collector' }))
    await waitFor(() => {
      expect(api.calls).toEqual([{ method: 'DELETE', path: `/api-keys/${hex(500)}` }])
    })
    expect(await within(drawer).findByText('Revoked')).toBeVisible()
    expect(within(drawer).queryByRole('button', { name: 'Revoke key edge-collector' })).toBeNull()
  })

  it('a failed revocation says so and leaves the key active', async () => {
    serveAdminApi({})
    server.use(
      http.delete('*/api/v1/api-keys/:id', () =>
        HttpResponse.json({ title: 'Internal Server Error', status: 500 }, { status: 500 }),
      ),
    )
    const user = userEvent.setup()
    open()
    const drawer = await openSource(user)
    await user.click(within(drawer).getByRole('button', { name: 'Revoke key edge-collector' }))
    await user.click(within(drawer).getByRole('button', { name: 'Revoke edge-collector' }))
    expect(await within(drawer).findByText(/Not revoked\./)).toBeVisible()
    expect(within(drawer).getAllByText('Active')).toHaveLength(2) // the source and the key
  })

  it('shows an expiring key as such', async () => {
    serveAdminApi({
      sources: [makeSource({ keys: [makeKey({ expires_at: '2026-12-07T12:00:00Z' })] })],
    })
    const user = userEvent.setup()
    open('/sources', 'analyst')
    const drawer = await openSource(user)
    expect(within(drawer).getByText(/Expires 7 Dec 2026, 12:00 UTC/)).toBeVisible()
  })
})
