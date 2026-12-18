import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it } from 'vitest'

import { getAccessToken } from '../../api/session'
import type { Role } from '../../api/schemas/workflow'
import { renderApp, sessionResponse } from '../../test/renderApp'
import { server } from '../../test/server'
import { makeAlert, mockSession, page, resetSession } from '../../test/workflowFixtures'

afterEach(resetSession)

type User = ReturnType<typeof userEvent.setup>

// Several hops (API 401, refresh refused, redirect, lazy page) sit between the click and the
// notice, so these waits are longer than the 1 s default; behaviour is asserted, not timing.
const WAIT = { timeout: 5000 }
const EXPIRED = ['Your session has ended. Sign in again to continue.', {}, WAIT] as const
const EXPIRED_LOOSE = [/Your session has ended/, {}, WAIT] as const
const SIGNED_OUT = ['You have been signed out.', {}, WAIT] as const

const unauthorized = () =>
  HttpResponse.json({ type: 't', title: 'Unauthorized', status: 401 }, { status: 401 })

const fillAndSubmit = async (user: User, button = 'Sign in') => {
  await user.type(await screen.findByLabelText('Username'), 'ann')
  await user.type(screen.getByLabelText('Password', { exact: true }), 'a-long-password')
  await user.click(screen.getByRole('button', { name: button }))
}

/** Logout answers with the given statuses in turn (the last one repeats); records each call. */
function logoutSequence(...statuses: (number | 'network')[]) {
  const calls: { csrf: string | null }[] = []
  server.use(
    http.post('*/api/v1/auth/logout', ({ request }) => {
      const status = statuses[Math.min(calls.length, statuses.length - 1)] ?? 500
      calls.push({ csrf: request.headers.get('x-requested-with') })
      if (status === 'network') return HttpResponse.error()
      return status === 204
        ? new HttpResponse(null, { status: 204 })
        : HttpResponse.json({ type: 't', title: 'Server error', status }, { status })
    }),
  )
  return calls
}

describe('wrong portal: revocation could not be confirmed', () => {
  const signInWrongPortal = async (role: Role = 'analyst') => {
    mockSession(role)
    const user = userEvent.setup()
    const utils = renderApp('/login/admin')
    await fillAndSubmit(user, 'Sign in as administrator')
    return { user, ...utils }
  }

  it.each([[500], [403], ['network']] as [number | 'network'][])(
    'a failed logout (%s) clears local state but does not claim the server revoked the session',
    async (outcome) => {
      const calls = logoutSequence(outcome)
      await signInWrongPortal()
      const alert = await screen.findByRole('alert')
      expect(alert).toHaveTextContent(/could not confirm/i)
      expect(alert).toHaveTextContent(/does not have administrator access/i)
      expect(alert).not.toHaveTextContent(/you have been signed out/i)
      expect(getAccessToken()).toBeNull()
      expect(calls).toHaveLength(1)
      expect(calls[0]?.csrf).toBe('soc-lite')
    },
  )

  it('offers a retry and keeps the form away so nobody signs in again by accident', async () => {
    logoutSequence(500)
    await signInWrongPortal()
    await screen.findByRole('alert')
    expect(screen.getByRole('button', { name: 'Try sign-out again' })).toBeEnabled()
    expect(screen.queryByLabelText('Username')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Password', { exact: true })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Analyst sign-in/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('navigation', { name: 'Primary' })).not.toBeInTheDocument()
  })

  it('a successful retry confirms the sign-out and brings the form back', async () => {
    const calls = logoutSequence(500, 204)
    const { user } = await signInWrongPortal()
    await screen.findByRole('alert')
    await user.click(screen.getByRole('button', { name: 'Try sign-out again' }))
    const alert = await screen.findByText(/you have been signed out/i)
    expect(alert).toBeVisible()
    expect(await screen.findByLabelText('Username')).toBeVisible()
    expect(screen.queryByText(/could not confirm/i)).not.toBeInTheDocument()
    expect(calls).toHaveLength(2)
    expect(calls[1]?.csrf).toBe('soc-lite')
  })

  it('a failed retry keeps the warning and can be tried again', async () => {
    const calls = logoutSequence(500)
    const { user } = await signInWrongPortal()
    await screen.findByRole('alert')
    await user.click(screen.getByRole('button', { name: 'Try sign-out again' }))
    await waitFor(() => {
      expect(calls).toHaveLength(2)
    })
    expect(await screen.findByRole('alert')).toHaveTextContent(/could not confirm/i)
    expect(screen.getByRole('button', { name: 'Try sign-out again' })).toBeEnabled()
    expect(screen.queryByLabelText('Username')).not.toBeInTheDocument()
  })

  it('shows a busy state while retrying and never double-submits', async () => {
    let release: () => void = () => undefined
    const gate = new Promise<void>((r) => {
      release = r
    })
    let calls = 0
    mockSession('viewer')
    server.use(
      http.post('*/api/v1/auth/logout', async () => {
        calls += 1
        if (calls === 1)
          return HttpResponse.json({ status: 500, title: 'x', type: 't' }, { status: 500 })
        await gate
        return new HttpResponse(null, { status: 204 })
      }),
    )
    const user = userEvent.setup()
    renderApp('/login/admin')
    await fillAndSubmit(user, 'Sign in as administrator')
    await screen.findByRole('alert')
    const retry = screen.getByRole('button', { name: 'Try sign-out again' })
    await user.click(retry)
    expect(retry).toBeDisabled()
    await user.click(retry)
    release()
    await screen.findByLabelText('Username')
    expect(calls).toBe(2)
  })

  it('lets the person deliberately continue to the sign-in form', async () => {
    logoutSequence(500)
    const { user } = await signInWrongPortal()
    await screen.findByRole('alert')
    await user.click(screen.getByRole('button', { name: 'Continue without confirming' }))
    expect(await screen.findByLabelText('Username')).toBeVisible()
  })

  it('writes nothing sensitive to web storage', async () => {
    logoutSequence(500)
    await signInWrongPortal()
    await screen.findByRole('alert')
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
  })
})

describe('session-ended notice', () => {
  /**
   * The first refresh (the reload) restores a session whose token is the default 'restored-token';
   * every later refresh is refused, and data calls made WITH that token get a 401. Calls made with
   * any other token (after signing in again) succeed, so no request is left failing and
   * refreshing in the background to pollute the next test.
   */
  const expireOn = (role: Role, loginAs: Role = role) => {
    let refreshes = 0
    const doomed = ({ request }: { request: Request }) =>
      request.headers.get('authorization') === 'Bearer restored-token'
        ? unauthorized()
        : HttpResponse.json({ items: [], next_cursor: null })
    server.use(
      http.post('*/api/v1/auth/refresh', () =>
        refreshes++ === 0 ? HttpResponse.json(sessionResponse(role)) : unauthorized(),
      ),
      http.get('*/api/v1/alerts', doomed),
      http.get('*/api/v1/events', doomed),
      http.get('*/api/v1/audit', doomed),
      http.get('*/api/v1/users', doomed),
      http.get('*/api/v1/api-keys', doomed),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    // Signing in again as the SAME account (same id) so the person can resume.
    server.use(
      http.post('*/api/v1/auth/login', () => HttpResponse.json(sessionResponse(loginAs, 'fresh'))),
    )
  }

  it('an expired analyst session lands on /login with a notice, not on a blank form', async () => {
    expireOn('analyst')
    const { router } = renderApp('/alerts')
    const notice = await screen.findByText(...EXPIRED)
    expect(notice).toHaveAttribute('role', 'status')
    expect(router.state.location.pathname).toBe('/login')
    expect(getAccessToken()).toBeNull()
    expect(document.body).not.toHaveTextContent('restored-token')
  })

  it('an expired administrator session returns to the administrator sign-in', async () => {
    expireOn('admin')
    const { router } = renderApp('/audit')
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Administrator sign-in' }),
    ).toBeVisible()
    expect(router.state.location.pathname).toBe('/login/admin')
    expect(screen.getByRole('status')).toHaveTextContent('Your session has ended')
  })

  it('the same administrator signing back in resumes the page they were on', async () => {
    expireOn('admin')
    const user = userEvent.setup()
    const { router } = renderApp('/audit')
    await fillAndSubmit(user, 'Sign in as administrator')
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/audit')
    })
  })

  it('a different administrator does not inherit that page', async () => {
    expireOn('admin')
    mockSession('admin') // another account (another id) signs in
    const user = userEvent.setup()
    const { router } = renderApp('/audit')
    await fillAndSubmit(user, 'Sign in as administrator')
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/admin')
    })
  })

  it.each([['viewer'], ['analyst']] as [Role][])(
    'an expired %s session returns to the analyst sign-in',
    async (role) => {
      expireOn(role)
      const { router } = renderApp('/events')
      expect(await screen.findByText(...EXPIRED_LOOSE)).toHaveAttribute('role', 'status')
      expect(router.state.location.pathname).toBe('/login')
    },
  )

  it('an explicit sign-out says so, and is not described as an expiry', async () => {
    server.use(
      http.get('*/api/v1/alerts', () =>
        HttpResponse.json(page([makeAlert({ title: 'Brute force' })])),
      ),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    const user = userEvent.setup()
    renderApp('/alerts', { signedInAs: 'analyst' })
    await screen.findByText('Brute force')
    await user.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(await screen.findByText(...SIGNED_OUT)).toHaveAttribute('role', 'status')
    expect(screen.queryByText(/session has ended/i)).not.toBeInTheDocument()
  })

  it('shows no notice on a fresh visit to either sign-in page', async () => {
    const { unmount } = renderApp('/login')
    await screen.findByLabelText('Username')
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
    unmount()
    renderApp('/login/admin')
    await screen.findByLabelText('Username')
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
  })

  it('does not trust notice or return values planted in navigation state', async () => {
    mockSession('analyst')
    const user = userEvent.setup()
    const { router } = renderApp('/login')
    await router.navigate('/login', {
      state: { reason: '<img src=x onerror=alert(1)>', from: '//evil.test' },
      replace: true,
    })
    await screen.findByLabelText('Username')
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
    await fillAndSubmit(user)
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/dashboard')
    })
  })
})
