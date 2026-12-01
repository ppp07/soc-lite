import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it } from 'vitest'

import { getAccessToken } from '../../api/session'
import { renderApp } from '../../test/renderApp'
import { server } from '../../test/server'
import { makeAlert, page, resetSession } from '../../test/workflowFixtures'

afterEach(resetSession)

const session = (role = 'analyst', token = 'restored-token', expires_in = 900) => ({
  access_token: token,
  token_type: 'bearer',
  expires_in,
  user: {
    id: '2'.repeat(24),
    username: 'ann',
    email: 'ann@example.com',
    role,
    is_active: true,
    created_at: '2026-12-01T00:00:00Z',
    last_login_at: null,
  },
})

describe('session restore after a reload', () => {
  it('signs the user back in from the refresh cookie, without showing the sign-in form', async () => {
    let refreshHeaders: Headers | undefined
    server.use(
      http.post('*/api/v1/auth/refresh', ({ request }) => {
        refreshHeaders = request.headers
        return HttpResponse.json(session())
      }),
      http.get('*/api/v1/alerts', () =>
        HttpResponse.json(page([makeAlert({ title: 'Brute force' })])),
      ),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    renderApp('/alerts')
    expect(await screen.findByText('Brute force')).toBeVisible()
    expect(screen.queryByLabelText('Username')).not.toBeInTheDocument()
    expect(getAccessToken()).toBe('restored-token')
    expect(refreshHeaders?.get('x-requested-with')).toBe('soc-lite')
    expect(refreshHeaders?.get('authorization')).toBeNull()
    expect(screen.getByText(/ann · analyst/)).toBeVisible()
  })

  it('shows a loading state, not the sign-in form, while the cookie is being tried', async () => {
    let release: () => void = () => undefined
    const gate = new Promise<void>((r) => {
      release = r
    })
    server.use(
      http.post('*/api/v1/auth/refresh', async () => {
        await gate
        return HttpResponse.json(session())
      }),
      http.get('*/api/v1/alerts', () => HttpResponse.json(page([]))),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    renderApp('/alerts')
    expect(await screen.findByRole('status')).toHaveTextContent('Loading')
    expect(screen.queryByLabelText('Username')).not.toBeInTheDocument()
    release()
    await waitFor(() => {
      expect(getAccessToken()).toBe('restored-token')
    })
  })

  it('asks for sign-in when there is no usable cookie, and holds no token', async () => {
    renderApp('/alerts') // default handler: refresh -> 401
    expect(await screen.findByLabelText('Username')).toBeVisible()
    expect(getAccessToken()).toBeNull()
  })

  it('does not pretend the user is signed out when the server cannot be reached, and can retry', async () => {
    let reachable = false
    server.use(
      http.post('*/api/v1/auth/refresh', () =>
        reachable ? HttpResponse.json(session()) : HttpResponse.error(),
      ),
      http.get('*/api/v1/alerts', () =>
        HttpResponse.json(page([makeAlert({ title: 'Back again' })])),
      ),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    const user = userEvent.setup()
    renderApp('/alerts')
    expect(await screen.findByText("Can't reach the server", {}, { timeout: 5000 })).toBeVisible()
    expect(screen.queryByLabelText('Username')).not.toBeInTheDocument() // not the sign-in form
    reachable = true
    await user.click(screen.getByRole('button', { name: /try again/i }))
    expect(await screen.findByText('Back again')).toBeVisible()
    expect(screen.queryByText("Can't reach the server")).not.toBeInTheDocument()
  }, 15_000)

  it('picks up a role change from the server on restore (viewer is read-only)', async () => {
    server.use(
      http.post('*/api/v1/auth/refresh', () => HttpResponse.json(session('viewer'))),
      http.get('*/api/v1/alerts', () => HttpResponse.json(page([makeAlert()]))),
    )
    renderApp('/alerts')
    expect(await screen.findByText(/ann · viewer/)).toBeVisible()
  })

  it('sign-out revokes server-side, clears the token and returns to sign-in', async () => {
    let logoutHeader: string | null = null
    server.use(
      http.post('*/api/v1/auth/refresh', () => HttpResponse.json(session())),
      http.post('*/api/v1/auth/logout', ({ request }) => {
        logoutHeader = request.headers.get('x-requested-with')
        return new HttpResponse(null, { status: 204 })
      }),
      http.get('*/api/v1/alerts', () =>
        HttpResponse.json(page([makeAlert({ title: 'Secret alert' })])),
      ),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    const user = userEvent.setup()
    renderApp('/alerts')
    await screen.findByText('Secret alert')
    await user.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(await screen.findByLabelText('Username')).toBeVisible()
    expect(screen.queryByText('Secret alert')).not.toBeInTheDocument()
    expect(getAccessToken()).toBeNull()
    await waitFor(() => {
      expect(logoutHeader).toBe('soc-lite')
    })
  })

  it('renews the access token before it expires, and ends the session if renewal is refused', async () => {
    let calls = 0
    server.use(
      http.post('*/api/v1/auth/refresh', () => {
        calls++
        // restore succeeds with a very short-lived token; the scheduled renewal is refused
        return calls === 1
          ? HttpResponse.json(session('analyst', 'short-lived', 1))
          : new HttpResponse(null, { status: 401 })
      }),
      http.get('*/api/v1/alerts', () => HttpResponse.json(page([makeAlert()]))),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    renderApp('/alerts')
    await screen.findByText(/ann · analyst/)
    // expires_in=1s is floored to the 5 s minimum renewal interval
    await waitFor(() => expect(calls).toBe(2), { timeout: 8000 })
    expect(await screen.findByLabelText('Username')).toBeVisible()
    expect(getAccessToken()).toBeNull()
  }, 15_000)
})
