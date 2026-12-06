import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { Role } from '../../api/schemas/workflow'
import { hex, makeKey, makeUser, SELF_ID, serveAdminApi } from '../../test/adminFixtures'
import { renderApp } from '../../test/renderApp'
import { server } from '../../test/server'
import { resetSession } from '../../test/workflowFixtures'
import { lockReason } from './labels'

afterEach(() => {
  resetSession()
  vi.restoreAllMocks()
  localStorage.clear()
  sessionStorage.clear()
})

const open = (path = '/admin', role: Role = 'admin') => renderApp(path, { signedInAs: role })
const usersTable = () => screen.findByRole('table', { name: 'Users' })
const rowOf = async (name: string) =>
  within(await usersTable())
    .getByText(name)
    .closest('tr') as HTMLElement

const PASSWORD = 'correct-horse-battery-STAPLE-9!'

describe('Administration: access by role', () => {
  it.each(['viewer', 'analyst'] as const)(
    'turns %s away without asking for users',
    async (role) => {
      let asked = 0
      const count = () => {
        asked += 1
        return HttpResponse.json({ items: [] })
      }
      server.use(http.get('*/api/v1/users', count), http.get('*/api/v1/api-keys', count))
      open('/admin', role)
      expect(await screen.findByText('Administrators only')).toBeVisible()
      expect(asked).toBe(0)
      expect(screen.queryByRole('link', { name: /Administration/ })).toBeNull()
    },
  )

  it('shows an administrator the page and its navigation entry', async () => {
    serveAdminApi({})
    open()
    expect(await usersTable()).toBeVisible()
    expect(screen.getByRole('link', { name: /Administration/ })).toBeVisible()
  })
})

describe('Administration: users', () => {
  it('lists users with role, state and last sign-in', async () => {
    serveAdminApi({
      users: [
        makeUser({ id: SELF_ID, username: 'ann', role: 'admin' }),
        makeUser({ username: 'bob', role: 'analyst' }),
        makeUser({
          id: hex(2),
          username: 'cy',
          role: 'viewer',
          is_active: false,
          last_login_at: null,
        }),
      ],
    })
    open()
    const cy = await rowOf('cy')
    expect(within(cy).getByText('Inactive')).toBeVisible()
    expect(within(cy).getByText('Never')).toBeVisible()
    expect(within(cy).getByText('Viewer')).toBeVisible()
    const bob = await rowOf('bob')
    expect(within(bob).getByText('Analyst')).toBeVisible()
    expect(within(bob).getByText('Active')).toBeVisible()
  })

  it('never offers to change your own role or deactivate yourself, and says why', async () => {
    const api = serveAdminApi({})
    open()
    const me = await rowOf('ann')
    expect(within(me).getByText('You')).toBeVisible()
    expect(within(me).getByRole('button', { name: 'Change role of ann' })).toBeDisabled()
    expect(within(me).getByRole('button', { name: 'Deactivate ann' })).toBeDisabled()
    expect(within(me).getByText(/cannot change your own role/)).toBeVisible()
    expect(api.calls).toHaveLength(0)
  })

  it('changes a role after confirmation, sending only the role', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open()
    await usersTable()
    await user.click(screen.getByRole('button', { name: 'Change role of bob' }))
    const confirm = screen.getByRole('alertdialog')
    const apply = within(confirm).getByRole('button', { name: 'Change role' })
    expect(apply).toBeDisabled() // the same role is not a change
    await user.selectOptions(within(confirm).getByLabelText('New role for bob'), 'admin')
    expect(within(confirm).getByText(/current sessions end/)).toBeVisible()
    await user.click(apply)
    await waitFor(() => {
      expect(api.calls).toEqual([
        { method: 'PATCH', path: `/users/${hex(1)}`, body: { role: 'admin' } },
      ])
    })
    await waitFor(async () => {
      expect(within(await rowOf('bob')).getByText('Administrator')).toBeVisible()
    })
    expect(screen.queryByRole('alertdialog')).toBeNull()
  })

  it('deactivates and reactivates only after confirmation', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open()
    await usersTable()
    await user.click(screen.getByRole('button', { name: 'Deactivate bob' }))
    const confirm = screen.getByRole('alertdialog')
    expect(confirm).toHaveTextContent(/can no longer sign in/)
    expect(api.calls).toHaveLength(0)
    await user.click(within(confirm).getByRole('button', { name: 'Deactivate bob' }))
    await waitFor(() => {
      expect(api.calls).toEqual([
        { method: 'PATCH', path: `/users/${hex(1)}`, body: { is_active: false } },
      ])
    })
    await waitFor(async () => {
      expect(within(await rowOf('bob')).getByText('Inactive')).toBeVisible()
    })
    await user.click(screen.getByRole('button', { name: 'Reactivate bob' }))
    await user.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Reactivate bob' }),
    )
    await waitFor(() => {
      expect(api.calls.at(-1)?.body).toEqual({ is_active: true })
    })
  })

  it('Cancel makes no request', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open()
    await usersTable()
    await user.click(screen.getByRole('button', { name: 'Deactivate bob' }))
    await user.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Cancel' }),
    )
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(api.calls).toHaveLength(0)
  })

  it('shows the server’s last-administrator refusal and leaves the user unchanged', async () => {
    // Another administrator exists as far as this page knows, but the server (which counts
    // active administrators at the moment of the change) refuses: the page must say so.
    serveAdminApi({
      users: [
        makeUser({ id: SELF_ID, username: 'ann', role: 'admin' }),
        makeUser({ username: 'carol', role: 'admin' }),
      ],
    })
    server.use(
      http.patch('*/api/v1/users/:id', () =>
        HttpResponse.json(
          {
            type: 'about:blank',
            title: 'Conflict',
            status: 409,
            detail: 'At least one active administrator must remain.',
          },
          { status: 409 },
        ),
      ),
    )
    const user = userEvent.setup()
    open()
    await usersTable()
    await user.click(screen.getByRole('button', { name: 'Deactivate carol' }))
    await user.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Deactivate carol' }),
    )
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(/Not changed\./)
    expect(alert).toHaveTextContent(/At least one active administrator must remain\./)
    expect(within(await rowOf('carol')).getByText('Active')).toBeVisible()
  })

  it('a server error is a failed change, not a success', async () => {
    serveAdminApi({})
    server.use(
      http.patch('*/api/v1/users/:id', () =>
        HttpResponse.json({ title: 'Internal Server Error', status: 500 }, { status: 500 }),
      ),
    )
    const user = userEvent.setup()
    open()
    await usersTable()
    await user.click(screen.getByRole('button', { name: 'Change role of bob' }))
    await user.selectOptions(screen.getByLabelText('New role for bob'), 'viewer')
    await user.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Change role' }),
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(/Not changed\./)
    expect(within(await rowOf('bob')).getByText('Analyst')).toBeVisible()
  })

  it('shows an error with retry, and the empty state', async () => {
    let n = 0
    server.use(
      http.get('*/api/v1/users', () => {
        n += 1
        return n === 1
          ? HttpResponse.json({ title: 'Internal Server Error', status: 500 }, { status: 500 })
          : HttpResponse.json({ items: [] })
      }),
      http.get('*/api/v1/api-keys', () => HttpResponse.json({ items: [] })),
    )
    const user = userEvent.setup()
    open()
    const retry = (
      await screen.findAllByRole('button', { name: /try again|retry/i })
    )[0] as HTMLElement
    await user.click(retry)
    expect(await screen.findByText('No users')).toBeVisible()
  })
})

describe('lockReason (last-administrator protection in the interface)', () => {
  const admins = [
    makeUser({ id: hex(1), username: 'a', role: 'admin' }),
    makeUser({ id: hex(2), username: 'b', role: 'admin' }),
  ]
  it('locks yourself', () => {
    expect(lockReason(admins[0] as never, hex(1), admins)).toMatch(/your own/)
  })
  it('locks the only active administrator', () => {
    const list = [admins[0] as never, makeUser({ id: hex(2), role: 'admin', is_active: false })]
    expect(lockReason(list[0] as never, hex(9), list)).toMatch(/only active administrator/)
  })
  it('does not lock an administrator while another is active', () => {
    expect(lockReason(admins[1] as never, hex(1), admins)).toBeNull()
  })
  it('does not lock other roles', () => {
    expect(lockReason(makeUser({ role: 'analyst' }), hex(9), admins)).toBeNull()
  })
})

describe('Administration: creating a user', () => {
  async function fill(user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement) {
    await user.type(within(dialog).getByLabelText('Username'), 'dana')
    await user.type(within(dialog).getByLabelText('Email'), 'dana@example.test')
    await user.type(within(dialog).getByLabelText('Initial password'), PASSWORD)
  }
  const openDialog = async (user: ReturnType<typeof userEvent.setup>) => {
    await usersTable()
    await user.click(screen.getByRole('button', { name: 'New user' }))
    return screen.findByRole('dialog', { name: 'New user' })
  }

  it('validates before sending', async () => {
    const api = serveAdminApi({})
    const user = userEvent.setup()
    open()
    const dialog = await openDialog(user)
    await user.type(within(dialog).getByLabelText('Username'), 'x')
    await user.click(within(dialog).getByRole('button', { name: 'Create user' }))
    expect(await within(dialog).findByText(/3 to 32 lower-case/)).toBeVisible()
    expect(within(dialog).getByText('Enter an email address.')).toBeVisible()
    expect(within(dialog).getByText('Enter a password.')).toBeVisible()
    expect(api.calls).toHaveLength(0)
  })

  it('creates the user, lists them, and keeps the password out of every cache, URL and store', async () => {
    const api = serveAdminApi({})
    const consoles = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => undefined),
    )
    const user = userEvent.setup()
    const { queryClient, router } = open()
    const dialog = await openDialog(user)
    await fill(user, dialog)
    expect(within(dialog).getByLabelText('Initial password')).toHaveAttribute('type', 'password')
    await user.selectOptions(within(dialog).getByLabelText('Role'), 'analyst')
    await user.click(within(dialog).getByRole('button', { name: 'Create user' }))
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: 'New user' })).toBeNull()
    })
    expect(api.calls[0]).toEqual({
      method: 'POST',
      path: '/users',
      body: { username: 'dana', email: 'dana@example.test', password: PASSWORD, role: 'analyst' },
    })
    expect(await rowOf('dana')).toBeVisible()

    const everything = [
      router.state.location.pathname + router.state.location.search,
      JSON.stringify({ ...localStorage }),
      JSON.stringify({ ...sessionStorage }),
      JSON.stringify(
        queryClient
          .getQueryCache()
          .getAll()
          .map((q) => [q.queryKey, q.state.data]),
      ),
      JSON.stringify(
        queryClient
          .getMutationCache()
          .getAll()
          .map((m) => [m.state.variables, m.state.data]),
      ),
      document.title,
      document.body.innerHTML,
      JSON.stringify(consoles.map((c) => c.mock.calls)),
    ].join('\n')
    expect(everything).not.toContain(PASSWORD)
  })

  it('shows the server’s password policy message and keeps the form for another try', async () => {
    serveAdminApi({})
    const user = userEvent.setup()
    open()
    const dialog = await openDialog(user)
    await user.type(within(dialog).getByLabelText('Username'), 'dana')
    await user.type(within(dialog).getByLabelText('Email'), 'dana@example.test')
    await user.type(within(dialog).getByLabelText('Initial password'), 'short')
    await user.click(within(dialog).getByRole('button', { name: 'Create user' }))
    expect(await within(dialog).findByText(/Not created\./)).toBeVisible()
    expect(within(dialog).getByText(/at least 12 characters/)).toBeVisible()
    expect(within(dialog).getByLabelText('Username')).toHaveValue('dana')
  })

  it('shows a duplicate-user refusal', async () => {
    serveAdminApi({})
    server.use(
      http.post('*/api/v1/users', () =>
        HttpResponse.json(
          {
            type: 'about:blank',
            title: 'Conflict',
            status: 409,
            detail: 'That username is taken.',
          },
          { status: 409 },
        ),
      ),
    )
    const user = userEvent.setup()
    open()
    const dialog = await openDialog(user)
    await fill(user, dialog)
    await user.click(within(dialog).getByRole('button', { name: 'Create user' }))
    expect(await within(dialog).findByText(/username is taken/)).toBeVisible()
  })
})

describe('Administration: API keys not attached to a source', () => {
  it('lists only keys without a source, and says where the others are managed', async () => {
    serveAdminApi({
      unattached: [makeKey({ id: hex(800), name: 'legacy-ingest', source_id: null })],
    })
    open()
    const t = await screen.findByRole('table', { name: 'API keys not attached to a source' })
    expect(within(t).getByText('legacy-ingest')).toBeVisible()
    expect(within(t).queryByText('edge-collector')).toBeNull() // belongs to a source
    expect(screen.getByText(/managed on the Sources page/)).toBeVisible()
    // There is no way to create a key here.
    expect(screen.queryByRole('button', { name: /issue|new key/i })).toBeNull()
  })

  it('says so when every key belongs to a source', async () => {
    serveAdminApi({})
    open()
    expect(await screen.findByText('No unattached keys')).toBeVisible()
  })

  it('revokes only after confirmation, and a failure leaves it active', async () => {
    const api = serveAdminApi({
      unattached: [makeKey({ id: hex(800), name: 'legacy-ingest', source_id: null })],
    })
    const user = userEvent.setup()
    open()
    await screen.findByRole('table', { name: 'API keys not attached to a source' })
    await user.click(screen.getByRole('button', { name: 'Revoke key legacy-ingest' }))
    expect(api.calls).toHaveLength(0)
    await user.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Revoke legacy-ingest' }),
    )
    await waitFor(() => {
      expect(api.calls).toEqual([{ method: 'DELETE', path: `/api-keys/${hex(800)}` }])
    })
    expect(await screen.findByText('Revoked')).toBeVisible()
  })

  it('a failed revocation is reported', async () => {
    serveAdminApi({
      unattached: [makeKey({ id: hex(800), name: 'legacy-ingest', source_id: null })],
    })
    server.use(
      http.delete('*/api/v1/api-keys/:id', () =>
        HttpResponse.json({ title: 'Internal Server Error', status: 500 }, { status: 500 }),
      ),
    )
    const user = userEvent.setup()
    open()
    await screen.findByRole('table', { name: 'API keys not attached to a source' })
    await user.click(screen.getByRole('button', { name: 'Revoke key legacy-ingest' }))
    await user.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Revoke legacy-ingest' }),
    )
    expect(await screen.findByText(/Not revoked\./)).toBeVisible()
    const keys = screen.getByRole('table', { name: 'API keys not attached to a source' })
    expect(within(keys).getByText('Active')).toBeVisible()
  })
})

describe('Administration: deep links from the audit log', () => {
  it('highlights the user named in ?user= and says so when it is unknown', async () => {
    serveAdminApi({ users: [makeUser({ id: hex(1), username: 'bob' })] })
    const { unmount } = open(`/admin?user=${hex(1)}`)
    const row = await rowOf('bob')
    expect(row).toHaveAttribute('aria-current', 'true')
    unmount()
    serveAdminApi({ users: [makeUser({ id: hex(1), username: 'bob' })] })
    open(`/admin?user=${hex(77)}`)
    expect(await screen.findByText('The user from the link is not in this list.')).toBeVisible()
  })

  it('explains a ?key= that is not an unattached key', async () => {
    serveAdminApi({})
    open(`/admin?key=${hex(9999)}`)
    expect(await screen.findByText(/The key from the link is not listed here/)).toBeVisible()
  })
})
