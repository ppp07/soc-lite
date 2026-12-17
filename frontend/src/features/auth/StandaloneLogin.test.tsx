import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it } from 'vitest'

import { getAccessToken } from '../../api/session'
import type { Role } from '../../api/schemas/workflow'
import { renderApp } from '../../test/renderApp'
import { server } from '../../test/server'
import { makeAlert, mockSession, page, resetSession } from '../../test/workflowFixtures'

afterEach(resetSession)

type User = ReturnType<typeof userEvent.setup>

const fillAndSubmit = async (user: User, button = 'Sign in') => {
  await user.type(await screen.findByLabelText('Username'), 'ann')
  await user.type(screen.getByLabelText('Password'), 'a-long-password')
  await user.click(screen.getByRole('button', { name: button }))
}

/** Records logout calls (the existing revocation endpoint) and the CSRF header they carry. */
function watchLogout() {
  const calls: { csrf: string | null }[] = []
  server.use(
    http.post('*/api/v1/auth/logout', ({ request }) => {
      calls.push({ csrf: request.headers.get('x-requested-with') })
      return new HttpResponse(null, { status: 204 })
    }),
  )
  return calls
}

const unauthorized = () =>
  HttpResponse.json({ type: 't', title: 'Unauthorized', status: 401 }, { status: 401 })

describe('standalone layout', () => {
  it.each([
    ['/login', 'Sign in'],
    ['/login/admin', 'Administrator sign-in'],
  ])('%s renders outside the application shell', async (path, heading) => {
    renderApp(path)
    expect(await screen.findByRole('heading', { level: 1, name: heading })).toBeVisible()
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1)
    expect(screen.queryByRole('navigation', { name: 'Primary' })).not.toBeInTheDocument()
    expect(screen.queryByRole('banner')).not.toBeInTheDocument()
    expect(screen.queryByText('Sample data')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Open navigation' })).not.toBeInTheDocument()
    expect(screen.getByRole('main')).toContainElement(screen.getByLabelText('Username'))
    expect(screen.getByRole('link', { name: 'Skip to main content' })).toHaveAttribute(
      'href',
      '#main',
    )
  })

  it('stays standalone on a narrow screen', async () => {
    renderApp('/login', { width: 390 })
    await screen.findByRole('heading', { level: 1, name: 'Sign in' })
    expect(screen.queryByRole('button', { name: 'Open navigation' })).not.toBeInTheDocument()
    expect(screen.getByLabelText('Username')).toBeVisible()
  })

  it('both portals use the same form controls and link to each other', async () => {
    const { router, unmount } = renderApp('/login')
    await screen.findByLabelText('Username')
    expect(screen.getByLabelText('Password')).toHaveAttribute('type', 'password')
    expect(screen.getByRole('button', { name: 'Show password' })).toBeVisible()
    expect(screen.getByRole('link', { name: /Administrator sign-in/ })).toHaveAttribute(
      'href',
      '/login/admin',
    )
    unmount()
    renderApp('/login/admin')
    await screen.findByLabelText('Username')
    expect(screen.getByLabelText('Password')).toHaveAttribute('type', 'password')
    expect(screen.getByRole('button', { name: 'Show password' })).toBeVisible()
    expect(screen.getByRole('link', { name: /Analyst sign-in/ })).toHaveAttribute('href', '/login')
    expect(router).toBeDefined()
  })

  it('labels the admin portal as administrator access', async () => {
    renderApp('/login/admin')
    expect(await screen.findByText('Administrator access')).toBeVisible()
  })

  it('does not treat the login pages as a post-login destination', async () => {
    mockSession('analyst')
    const user = userEvent.setup()
    const { router } = renderApp('/login')
    await router.navigate('/login', { state: { from: '/login/admin' }, replace: true })
    await fillAndSubmit(user)
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/dashboard')
    })
  })
})

describe('where each role lands', () => {
  it.each([
    ['/login', 'analyst', '/dashboard'],
    ['/login', 'viewer', '/dashboard'],
    ['/login', 'admin', '/admin'],
    ['/login/admin', 'admin', '/admin'],
  ] as [string, Role, string][])('%s as %s goes to %s', async (path, role, landing) => {
    mockSession(role)
    const user = userEvent.setup()
    const { router } = renderApp(path)
    await fillAndSubmit(user, path === '/login' ? 'Sign in' : 'Sign in as administrator')
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(landing)
    })
    expect(getAccessToken()).not.toBeNull()
  })

  it.each([['analyst'], ['viewer'], ['admin']] as [Role][])(
    'an already signed-in %s opening /login is sent on to their landing page',
    async (role) => {
      const { router } = renderApp('/login', { signedInAs: role })
      await waitFor(() => {
        expect(router.state.location.pathname).toBe(role === 'admin' ? '/admin' : '/dashboard')
      })
    },
  )

  it('an already signed-in admin opening /login/admin is sent to /admin', async () => {
    const { router } = renderApp('/login/admin', { signedInAs: 'admin' })
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/admin')
    })
  })

  it('an admin who was heading to a specific page still gets there', async () => {
    mockSession('admin')
    server.use(
      http.get('*/api/v1/alerts', () => HttpResponse.json(page([makeAlert({ title: 'Seen' })]))),
      http.get('*/api/v1/incidents', () => HttpResponse.json(page([]))),
    )
    const user = userEvent.setup()
    const { router } = renderApp('/alerts')
    await fillAndSubmit(user)
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/alerts')
    })
  })
})

describe('wrong portal: a non-admin signing in through /login/admin', () => {
  it.each([['analyst'], ['viewer']] as [Role][])(
    'a %s is signed out through the existing revocation flow and told why',
    async (role) => {
      mockSession(role)
      const logouts = watchLogout()
      const user = userEvent.setup()
      const { router } = renderApp('/login/admin')
      await fillAndSubmit(user, 'Sign in as administrator')
      const message = await screen.findByRole('alert')
      expect(message).toHaveTextContent(/does not have administrator access/i)
      expect(message).not.toHaveTextContent(/password/i)
      expect(logouts).toEqual([{ csrf: 'soc-lite' }])
      expect(getAccessToken()).toBeNull()
      expect(router.state.location.pathname).toBe('/login/admin')
      expect(screen.queryByRole('navigation', { name: 'Primary' })).not.toBeInTheDocument()
    },
  )

  it('the wrong-portal message offers the analyst sign-in and the form is usable again', async () => {
    mockSession('analyst')
    watchLogout()
    const user = userEvent.setup()
    renderApp('/login/admin')
    await fillAndSubmit(user, 'Sign in as administrator')
    await screen.findByRole('alert')
    expect(screen.getByRole('link', { name: /Analyst sign-in/ })).toHaveAttribute('href', '/login')
    expect(screen.getByLabelText('Password')).toHaveValue('')
    expect(screen.getByRole('button', { name: 'Sign in as administrator' })).toBeEnabled()
  })

  it('an admin is not signed out', async () => {
    mockSession('admin')
    const logouts = watchLogout()
    const user = userEvent.setup()
    renderApp('/login/admin')
    await fillAndSubmit(user, 'Sign in as administrator')
    await waitFor(() => {
      expect(getAccessToken()).not.toBeNull()
    })
    expect(logouts).toEqual([])
  })

  it('an analyst already signed in who opens /login/admin is told, not signed out silently', async () => {
    const logouts = watchLogout()
    const user = userEvent.setup()
    const { router } = renderApp('/login/admin', { signedInAs: 'analyst' })
    expect(await screen.findByText(/does not have administrator access/i)).toBeVisible()
    expect(router.state.location.pathname).toBe('/login/admin')
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument()
    expect(logouts).toEqual([])
    await user.click(screen.getByRole('button', { name: 'Sign out' }))
    await waitFor(() => {
      expect(getAccessToken()).toBeNull()
    })
    expect(logouts).toHaveLength(1)
  })
})

describe('failed sign-in', () => {
  it.each([
    ['/login', 'Sign in'],
    ['/login/admin', 'Sign in as administrator'],
  ])(
    'keeps the generic message on %s, clears the password and returns focus to it',
    async (path, button) => {
      server.use(http.post('*/api/v1/auth/login', unauthorized))
      const user = userEvent.setup()
      const { router } = renderApp(path)
      await fillAndSubmit(user, button)
      expect(await screen.findByRole('alert')).toHaveTextContent('Incorrect username or password.')
      expect(screen.getByLabelText('Password')).toHaveValue('')
      await waitFor(() => {
        expect(screen.getByLabelText('Password')).toHaveFocus()
      })
      expect(screen.getByLabelText('Username')).toHaveValue('ann')
      expect(router.state.location.pathname).toBe(path)
    },
  )

  it('says so when sign-in is rate limited', async () => {
    server.use(
      http.post('*/api/v1/auth/login', () =>
        HttpResponse.json({ type: 't', title: 'Too many', status: 429 }, { status: 429 }),
      ),
    )
    const user = userEvent.setup()
    renderApp('/login')
    await fillAndSubmit(user)
    expect(await screen.findByRole('alert')).toHaveTextContent(/too many sign-in attempts/i)
  })

  it('shows a network failure differently from bad credentials', async () => {
    server.use(http.post('*/api/v1/auth/login', () => HttpResponse.error()))
    const user = userEvent.setup()
    renderApp('/login')
    await fillAndSubmit(user)
    const alert = await screen.findByRole('alert')
    expect(alert).not.toHaveTextContent('Incorrect username or password.')
  })
})

describe('form behaviour', () => {
  it('shows and hides the password without losing what was typed', async () => {
    const user = userEvent.setup()
    renderApp('/login')
    const field = await screen.findByLabelText('Password')
    await user.type(field, 'secret-value')
    const toggle = screen.getByRole('button', { name: 'Show password' })
    expect(toggle).toHaveAttribute('aria-pressed', 'false')
    await user.click(toggle)
    expect(field).toHaveAttribute('type', 'text')
    expect(field).toHaveValue('secret-value')
    expect(toggle).toHaveAttribute('aria-pressed', 'true')
    await user.click(toggle)
    expect(field).toHaveAttribute('type', 'password')
  })

  it('hides the password again after a failed attempt', async () => {
    server.use(http.post('*/api/v1/auth/login', unauthorized))
    const user = userEvent.setup()
    renderApp('/login')
    await user.click(await screen.findByRole('button', { name: 'Show password' }))
    await fillAndSubmit(user)
    await screen.findByRole('alert')
    expect(screen.getByLabelText('Password')).toHaveAttribute('type', 'password')
  })

  it('validates empty fields inline, without calling the server', async () => {
    let calls = 0
    server.use(
      http.post('*/api/v1/auth/login', () => {
        calls += 1
        return unauthorized()
      }),
    )
    const user = userEvent.setup()
    renderApp('/login')
    await user.click(await screen.findByRole('button', { name: 'Sign in' }))
    const username = screen.getByLabelText('Username')
    expect(username).toHaveAttribute('aria-invalid', 'true')
    expect(username).toHaveAccessibleDescription('Enter your username.')
    expect(username).toHaveFocus()
    await user.type(username, 'ann')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(screen.getByLabelText('Password')).toHaveAccessibleDescription('Enter your password.')
    expect(screen.getByLabelText('Password')).toHaveFocus()
    expect(calls).toBe(0)
  })

  it('treats a whitespace-only username as empty', async () => {
    const user = userEvent.setup()
    renderApp('/login')
    await user.type(await screen.findByLabelText('Username'), '   ')
    await user.type(screen.getByLabelText('Password'), 'x')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(screen.getByLabelText('Username')).toHaveAttribute('aria-invalid', 'true')
  })

  it('shows a busy state while signing in and ignores a second submit', async () => {
    let release: () => void = () => undefined
    const gate = new Promise<void>((r) => {
      release = r
    })
    let calls = 0
    mockSession('analyst')
    server.use(
      http.post('*/api/v1/auth/login', async () => {
        calls += 1
        await gate
        return unauthorized()
      }),
    )
    const user = userEvent.setup()
    renderApp('/login')
    await fillAndSubmit(user)
    const button = screen.getByRole('button', { name: 'Sign in' })
    expect(button).toHaveAttribute('aria-busy', 'true')
    expect(button).toBeDisabled()
    expect(screen.getByLabelText('Username')).toHaveAttribute('readonly')
    await user.type(screen.getByLabelText('Password'), '{Enter}')
    release()
    await screen.findByRole('alert')
    expect(calls).toBe(1)
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeEnabled()
  })

  it('can be completed with the keyboard alone, Enter submitting', async () => {
    mockSession('analyst')
    const user = userEvent.setup()
    const { router } = renderApp('/login')
    await screen.findByLabelText('Username')
    await user.tab() // skip link
    await user.tab()
    expect(screen.getByLabelText('Username')).toHaveFocus()
    await user.keyboard('ann')
    await user.tab()
    expect(screen.getByLabelText('Password')).toHaveFocus()
    await user.keyboard('a-long-password{Enter}')
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/dashboard')
    })
  })

  it('no longer claims the session ends on reload', async () => {
    renderApp('/login')
    await screen.findByLabelText('Username')
    expect(document.body).not.toHaveTextContent(/until you reload/i)
    expect(document.body).not.toHaveTextContent(/no “remember me”/i)
  })

  it('never writes credentials or tokens to web storage', async () => {
    mockSession('analyst')
    const user = userEvent.setup()
    renderApp('/login')
    await fillAndSubmit(user)
    await waitFor(() => {
      expect(getAccessToken()).not.toBeNull()
    })
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
  })
})

describe("the next user does not inherit the previous user's page", () => {
  it('after an explicit sign-out the next sign-in lands on the role landing page', async () => {
    server.use(
      http.get('*/api/v1/alerts', () =>
        HttpResponse.json(page([makeAlert({ title: 'Brute force' })])),
      ),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    const user = userEvent.setup()
    const { router } = renderApp('/alerts', { signedInAs: 'analyst' })
    await screen.findByText('Brute force')
    await user.click(screen.getByRole('button', { name: 'Sign out' }))
    await screen.findByLabelText('Username')
    expect(router.state.location.pathname).toBe('/login')
    expect((router.state.location.state as { from?: string } | null)?.from).toBeUndefined()
    mockSession('analyst')
    await fillAndSubmit(user)
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/dashboard')
    })
  })

  it('a different user signing in after an expired session does not land on that page', async () => {
    let calls = 0
    server.use(
      http.post('*/api/v1/auth/refresh', () =>
        calls++ === 0
          ? HttpResponse.json({
              access_token: 't',
              token_type: 'bearer',
              expires_in: 900,
              user: {
                id: '9'.repeat(24),
                username: 'zed',
                email: 'zed@example.com',
                role: 'analyst',
                is_active: true,
                created_at: '2026-12-01T00:00:00Z',
                last_login_at: null,
              },
            })
          : unauthorized(),
      ),
      http.get('*/api/v1/alerts', unauthorized),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    const user = userEvent.setup()
    const { router } = renderApp('/alerts')
    await screen.findByLabelText('Username')
    mockSession('analyst') // a different account (another id) signs in
    await fillAndSubmit(user)
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/dashboard')
    })
  })
})
