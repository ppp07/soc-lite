import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it } from 'vitest'

import { getAccessToken } from '../../api/session'
import { renderApp, sessionResponse } from '../../test/renderApp'
import { server } from '../../test/server'
import { makeAlert, mockSession, page, resetSession } from '../../test/workflowFixtures'
import type { Role } from '../../api/schemas/workflow'

afterEach(resetSession)

async function submitLogin(user: ReturnType<typeof userEvent.setup>) {
  await user.type(await screen.findByLabelText('Username'), 'ann')
  await user.type(screen.getByLabelText('Password'), 'pw')
  await user.click(screen.getByRole('button', { name: 'Sign in' }))
}

const listsStub = () =>
  server.use(
    http.get('*/api/v1/alerts', () =>
      HttpResponse.json(page([makeAlert({ title: 'Brute force' })])),
    ),
    http.get('*/api/v1/incidents', () => HttpResponse.json(page([]))),
  )

describe('route guard', () => {
  it.each(['/dashboard', '/alerts', '/incidents', '/events', '/rules', '/response', '/ml'])(
    'sends a signed-out visitor from %s to /login and shows exactly one sign-in form',
    async (path) => {
      const { router } = renderApp(path)
      expect(await screen.findByRole('heading', { level: 1, name: 'Sign in' })).toBeVisible()
      expect(router.state.location.pathname).toBe('/login')
      expect(screen.getAllByLabelText('Username')).toHaveLength(1)
      expect(getAccessToken()).toBeNull()
    },
  )

  it('shows the login card on its own: no sidebar, top bar or sample-data label', async () => {
    renderApp('/alerts')
    await screen.findByRole('heading', { level: 1, name: 'Sign in' })
    expect(screen.queryByRole('navigation', { name: 'Primary' })).not.toBeInTheDocument()
    expect(screen.queryByRole('banner')).not.toBeInTheDocument()
    expect(screen.queryByText('Sample data')).not.toBeInTheDocument()
    expect(screen.getByRole('main')).toContainElement(screen.getByLabelText('Username'))
  })

  it('moves focus to the sign-in heading after being redirected', async () => {
    renderApp('/dashboard')
    const heading = await screen.findByRole('heading', { level: 1, name: 'Sign in' })
    await waitFor(() => {
      expect(heading).toHaveFocus()
    })
  })

  it('leaves the not-found page public', async () => {
    const { router } = renderApp('/nowhere')
    expect(await screen.findByRole('heading', { level: 1, name: 'Page not found' })).toBeVisible()
    expect(router.state.location.pathname).toBe('/nowhere')
  })

  it('shows a loading state, not a redirect, while the refresh cookie is being tried', async () => {
    let release: () => void = () => undefined
    const gate = new Promise<void>((r) => {
      release = r
    })
    server.use(
      http.post('*/api/v1/auth/refresh', async () => {
        await gate
        return HttpResponse.json(sessionResponse('analyst'))
      }),
    )
    listsStub()
    server.use(http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })))
    const { router } = renderApp('/alerts')
    expect(await screen.findByRole('status')).toBeVisible()
    expect(router.state.location.pathname).toBe('/alerts')
    release()
    expect(await screen.findByText('Brute force')).toBeVisible()
    expect(router.state.location.pathname).toBe('/alerts')
  })
})

describe('returning to the requested page after login', () => {
  it('returns to the original path, query string included', async () => {
    mockSession('analyst')
    listsStub()
    const user = userEvent.setup()
    const { router } = renderApp('/alerts?status=open')
    await submitLogin(user)
    expect(await screen.findByText('Brute force')).toBeVisible()
    expect(router.state.location.pathname).toBe('/alerts')
    expect(router.state.location.search).toBe('?status=open')
  })

  it('goes to the dashboard when /login was opened directly', async () => {
    mockSession('analyst')
    const user = userEvent.setup()
    const { router } = renderApp('/login')
    await submitLogin(user)
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/dashboard')
    })
  })

  it('ignores an unsafe return target planted in navigation state', async () => {
    mockSession('analyst')
    const user = userEvent.setup()
    const { router } = renderApp('/login')
    await router.navigate('/login', { state: { from: 'https://evil.test/' }, replace: true })
    await submitLogin(user)
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/dashboard')
    })
  })

  it('does not show the sign-in form to someone who is already signed in', async () => {
    const { router } = renderApp('/login', { signedInAs: 'analyst' })
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/dashboard')
    })
    expect(screen.queryByLabelText('Username')).not.toBeInTheDocument()
  })

  it('shows a bad-credentials message on the login page and stays there', async () => {
    server.use(
      http.post('*/api/v1/auth/login', () =>
        HttpResponse.json({ type: 't', title: 'Unauthorized', status: 401 }, { status: 401 }),
      ),
    )
    const user = userEvent.setup()
    const { router } = renderApp('/incidents')
    await submitLogin(user)
    expect(await screen.findByRole('alert')).toHaveTextContent('Incorrect username or password.')
    expect(router.state.location.pathname).toBe('/login')
  })
})

describe('sign-out and ended sessions', () => {
  it('signing out clears the token and the cached data, and shows the login page', async () => {
    listsStub()
    server.use(http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })))
    const user = userEvent.setup()
    const { router, queryClient } = renderApp('/alerts', { signedInAs: 'analyst' })
    expect(await screen.findByText('Brute force')).toBeVisible()
    await user.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(await screen.findByLabelText('Username')).toBeVisible()
    expect(router.state.location.pathname).toBe('/login')
    expect(getAccessToken()).toBeNull()
    expect(queryClient.getQueryCache().getAll()).toHaveLength(0)
    expect(screen.queryByText('Brute force')).not.toBeInTheDocument()
  })

  it('an expired session (401, refresh refused) lands on /login without showing stale data', async () => {
    let calls = 0
    server.use(
      http.post('*/api/v1/auth/refresh', () =>
        calls++ === 0
          ? HttpResponse.json(sessionResponse('analyst'))
          : HttpResponse.json({ type: 't', title: 'Unauthorized', status: 401 }, { status: 401 }),
      ),
      http.get('*/api/v1/alerts', () =>
        HttpResponse.json({ type: 't', title: 'Unauthorized', status: 401 }, { status: 401 }),
      ),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    const { router } = renderApp('/alerts')
    expect(await screen.findByLabelText('Username')).toBeVisible()
    expect(router.state.location.pathname).toBe('/login')
    expect(getAccessToken()).toBeNull()
  })

  it('after an expired session, signing in again returns to the page that was open', async () => {
    let calls = 0
    server.use(
      http.post('*/api/v1/auth/refresh', () =>
        calls++ === 0
          ? HttpResponse.json(sessionResponse('analyst'))
          : HttpResponse.json({ type: 't', title: 'Unauthorized', status: 401 }, { status: 401 }),
      ),
    )
    let expired = true
    server.use(
      http.get('*/api/v1/alerts', () =>
        expired
          ? HttpResponse.json({ type: 't', title: 'Unauthorized', status: 401 }, { status: 401 })
          : HttpResponse.json(page([makeAlert({ title: 'Brute force' })])),
      ),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    mockSession('analyst')
    const user = userEvent.setup()
    const { router } = renderApp('/alerts')
    await submitLogin(user)
    expired = false
    expect(await screen.findByText('Brute force')).toBeVisible()
    expect(router.state.location.pathname).toBe('/alerts')
  })
})

describe('role permissions on administrative pages', () => {
  const adminPages = [
    ['/admin', 'Administration'],
    ['/audit', 'Audit'],
  ] as const

  it.each(adminPages)('lets an admin open %s', async (path, title) => {
    renderApp(path, { signedInAs: 'admin' })
    expect(await screen.findByRole('heading', { level: 1, name: title })).toBeVisible()
  })

  it.each([
    ['viewer', '/admin'],
    ['viewer', '/audit'],
    ['analyst', '/admin'],
    ['analyst', '/audit'],
  ] as [Role, string][])('shows %s an access-denied page at %s', async (role, path) => {
    renderApp(path, { signedInAs: role })
    expect(await screen.findByRole('heading', { level: 1, name: 'Access denied' })).toBeVisible()
    expect(screen.queryByRole('heading', { level: 1, name: /Administration|Audit/ })).toBeNull()
    expect(screen.getByRole('link', { name: 'Back to the dashboard' })).toBeVisible()
  })

  it('a signed-out visitor to /admin signs in first, then is checked against their role', async () => {
    mockSession('viewer')
    const user = userEvent.setup()
    const { router } = renderApp('/admin')
    await submitLogin(user)
    expect(await screen.findByRole('heading', { level: 1, name: 'Access denied' })).toBeVisible()
    expect(router.state.location.pathname).toBe('/admin')
  })

  it('lists the admin areas in the navigation for admins only', async () => {
    renderApp('/dashboard', { signedInAs: 'admin' })
    const nav = await screen.findByRole('navigation', { name: 'Primary' })
    expect(within(nav).getByRole('link', { name: /^Audit/ })).toBeVisible()
    expect(within(nav).getByRole('link', { name: /^Administration/ })).toBeVisible()
    expect(within(nav).getByText('Govern')).toBeVisible()
  })

  it.each(['viewer', 'analyst'] as Role[])(
    'hides the admin areas (and their empty group) from a %s, yet keeps the route guarded',
    async (role) => {
      const { router } = renderApp('/dashboard', { signedInAs: role })
      const nav = await screen.findByRole('navigation', { name: 'Primary' })
      expect(within(nav).getByRole('link', { name: /^Alerts/ })).toBeVisible()
      expect(within(nav).queryByRole('link', { name: /^Audit/ })).not.toBeInTheDocument()
      expect(within(nav).queryByRole('link', { name: /^Administration/ })).not.toBeInTheDocument()
      expect(within(nav).queryByText('Govern')).not.toBeInTheDocument()
      // Typing the address still lands on the denial page, not on the admin page.
      await router.navigate('/admin')
      expect(await screen.findByRole('heading', { level: 1, name: 'Access denied' })).toBeVisible()
    },
  )

  it('renders no application navigation at all for a signed-out visitor on the login page', async () => {
    renderApp('/login')
    await screen.findByRole('heading', { level: 1, name: 'Sign in' })
    expect(screen.queryByRole('navigation', { name: 'Primary' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /^Administration/ })).not.toBeInTheDocument()
  })
})
