/**
 * [real backend] Authentication and authorization end to end: the real FastAPI app, a throwaway
 * MongoDB, seeded disposable accounts and real cookies. Run with scripts/e2e-real-backend.sh.
 * Nothing here is mocked except where a test says "injected fault".
 */
import { expect, test } from '@playwright/test'

import { loadAccounts, type Account, type AccountKey } from './support/accounts'
import { apiLogin, apiLoginStatus, apiRequest, refreshCookieFrom, refreshWith } from './support/api'
import {
  expectNoWebStorage,
  expectPath,
  expectStandalone,
  fillCredentials,
  hasRefreshCookie,
  passwordField,
  signInVia,
  submitName,
  usernameField,
} from './support/ui'

const accounts = loadAccounts()
test.skip(accounts === null, 'no E2E_CREDENTIALS_FILE: run scripts/e2e-real-backend.sh')

const acct = (key: AccountKey): Account => {
  if (accounts === null) throw new Error('real backend not configured')
  return accounts[key]
}

const unauthenticated = { status: 401 }

test.describe('[real backend] anonymous visitors', () => {
  test('a protected page sends the visitor to /login, and sign-in returns to it', async ({
    page,
  }) => {
    await page.goto('/alerts')
    await expectPath(page, '/login')
    await expectStandalone(page)
    await fillCredentials(page, acct('analyst').username, acct('analyst').password)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expectPath(page, '/alerts')
    await expect(page.getByRole('navigation', { name: 'Primary' })).toBeVisible()
  })

  test('the API rejects anonymous requests', async ({ playwright }) => {
    for (const path of ['/api/v1/users', '/api/v1/audit', '/api/v1/alerts', '/api/v1/auth/me']) {
      const res = await apiRequest(playwright, null, 'GET', path)
      expect(res.status, path).toBe(unauthenticated.status)
    }
  })

  test('an unknown path shows a standalone not-found page with a link to sign in', async ({
    page,
  }) => {
    await page.goto('/no/such/page')
    await expect(page.getByRole('heading', { level: 1, name: 'Page not found' })).toBeVisible()
    await expectStandalone(page)
    await page.getByRole('link', { name: 'Go to sign in' }).click()
    await expectPath(page, '/login')
  })

  test('a wrong password shows only the generic message and stays on the page', async ({
    page,
  }) => {
    await page.goto('/login')
    await fillCredentials(page, acct('analyst').username, 'not-the-password-0')
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(page.getByRole('alert')).toHaveText('Incorrect username or password.')
    await expectPath(page, '/login')
    expect(await hasRefreshCookie(page)).toBe(false)
  })

  test('an account locked by repeated failures gets the same generic message, even with the right password', async ({
    page,
    playwright,
  }) => {
    const user = acct('lockme')
    for (let i = 0; i < 5; i++) {
      expect(await apiLoginStatus(playwright, user.username, `wrong-attempt-${String(i)}`)).toBe(
        401,
      )
    }
    await page.goto('/login')
    await fillCredentials(page, user.username, user.password)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(page.getByRole('alert')).toHaveText('Incorrect username or password.')
    expect(await hasRefreshCookie(page)).toBe(false)
  })
})

test.describe('[real backend] sensitive data', () => {
  test('no password, and no refresh-cookie value, appears in any API response or console message', async ({
    page,
    context,
  }) => {
    const a = acct('analyst')
    const wrong = `${a.password}-not-the-password` // contains the real one: a leak of either is caught
    const bodies: string[] = []
    const consoleText: string[] = []
    page.on('console', (m) => consoleText.push(m.text()))
    page.on('pageerror', (e) => consoleText.push(e.message))
    page.on('response', (r) => {
      if (new URL(r.url()).pathname.startsWith('/api/')) {
        void r.text().then(
          (t) => bodies.push(t),
          () => undefined,
        )
      }
    })

    // A refused sign-in, a successful one, a reload (refresh), a page that makes real calls,
    // and a sign-out: every kind of response the sign-in flow produces.
    await page.goto('/login')
    await fillCredentials(page, a.username, wrong)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(page.getByRole('alert')).toHaveText('Incorrect username or password.')
    await fillCredentials(page, a.username, a.password)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expectPath(page, '/dashboard')
    const cookie = (await context.cookies()).find((c) => c.name === 'soc_refresh')?.value ?? ''
    expect(cookie.length).toBeGreaterThan(20)
    await page.reload()
    await expectPath(page, '/dashboard')
    await page.getByRole('button', { name: 'Sign out' }).click()
    await expectPath(page, '/login')
    await page.waitForTimeout(300) // let the last response bodies be collected

    const haystack = [...bodies, ...consoleText].join('\n')
    expect(bodies.length).toBeGreaterThan(3)
    expect(haystack).not.toContain(a.password)
    expect(haystack).not.toContain(wrong)
    expect(haystack).not.toContain(cookie) // HttpOnly cookie value never travels in a body
    expect(haystack).not.toMatch(/Traceback|File ".*\.py"/)
  })
})

test.describe('[real backend] analyst', () => {
  test('signs in to the dashboard, survives a reload, and signs out', async ({ page }) => {
    const user = acct('analyst')
    await signInVia(page, 'analyst', user)
    await expectPath(page, '/dashboard')
    await expect(page.getByRole('navigation', { name: 'Primary' })).toBeVisible()
    await expect(page.getByText(`${user.username} · analyst`)).toBeVisible()
    expect(await hasRefreshCookie(page)).toBe(true)
    await expectNoWebStorage(page)

    await page.reload() // the access token lived in memory: this restores from the cookie
    await expectPath(page, '/dashboard')
    await expect(page.getByText(`${user.username} · analyst`)).toBeVisible()
    await expect(usernameField(page)).toHaveCount(0)

    await page.getByRole('button', { name: 'Sign out' }).click()
    await expectPath(page, '/login')
    await expect(page.getByText('You have been signed out.')).toBeVisible()
    await expectStandalone(page)
    expect(await hasRefreshCookie(page)).toBe(false)

    await page.goto('/alerts') // protected again
    await expectPath(page, '/login')
  })

  test('back after signing out never shows protected pages', async ({ page }) => {
    await signInVia(page, 'analyst', acct('analyst'))
    await expectPath(page, '/dashboard')
    await page.getByRole('link', { name: 'Alerts' }).click()
    await expectPath(page, '/alerts')
    await page.getByRole('button', { name: 'Sign out' }).click()
    await expectPath(page, '/login')
    await page.goBack()
    await expectPath(page, '/login')
    await expect(page.getByRole('heading', { level: 1, name: 'Alerts' })).toHaveCount(0)
    await expectStandalone(page)
  })

  test('cannot open administrator pages: the guard shows 403 and no admin API call is made', async ({
    page,
  }) => {
    await signInVia(page, 'analyst', acct('analyst'))
    await expectPath(page, '/dashboard')
    const adminCalls: string[] = []
    page.on('request', (req) => {
      const path = new URL(req.url()).pathname
      if (/^\/api\/v1\/(users$|audit|api-keys)/.test(path)) adminCalls.push(path)
    })
    for (const path of ['/admin', '/audit']) {
      await page.goto(path) // typed address: reload, then restore from the cookie
      await expect(page.getByRole('heading', { level: 1, name: 'Access denied' })).toBeVisible()
      await expectPath(page, path)
    }
    expect(adminCalls).toEqual([])
    await expect(page.getByRole('link', { name: /^Administration/ })).toHaveCount(0)
  })

  test('the API itself refuses administrator operations and allows analyst ones', async ({
    playwright,
  }) => {
    const { token } = await apiLogin(playwright, acct('analyst'))
    for (const path of ['/api/v1/users', '/api/v1/audit', '/api/v1/api-keys']) {
      expect((await apiRequest(playwright, token, 'GET', path)).status, path).toBe(403)
    }
    expect((await apiRequest(playwright, token, 'POST', '/api/v1/users', {})).status).toBe(403)
    expect((await apiRequest(playwright, token, 'GET', '/api/v1/sources')).status).toBe(200)
    expect((await apiRequest(playwright, token, 'GET', '/api/v1/users/assignable')).status).toBe(
      200,
    )
    expect((await apiRequest(playwright, token, 'GET', '/api/v1/auth/me')).status).toBe(200)
  })

  test('the role the server reports is the database role: /auth/me says analyst, whatever the page used', async ({
    playwright,
  }) => {
    const { token } = await apiLogin(playwright, acct('analyst'))
    const me = await apiRequest(playwright, token, 'GET', '/api/v1/auth/me')
    expect((me.body as { role: string }).role).toBe('analyst')
  })
})

test.describe('[real backend] viewer', () => {
  test('signs in to the dashboard, is read-only, and is refused admin and analyst pages', async ({
    page,
    playwright,
  }) => {
    const user = acct('viewer')
    await signInVia(page, 'analyst', user)
    await expectPath(page, '/dashboard')
    await expect(page.getByText(`${user.username} · viewer`)).toBeVisible()
    await expect(page.getByRole('link', { name: /^Sources/ })).toHaveCount(0)
    for (const path of ['/admin', '/audit', '/sources']) {
      await page.goto(path)
      await expect(page.getByRole('heading', { level: 1, name: 'Access denied' })).toBeVisible()
    }
    const { token } = await apiLogin(playwright, user)
    expect((await apiRequest(playwright, token, 'GET', '/api/v1/alerts')).status).toBe(200)
    for (const path of ['/api/v1/users', '/api/v1/audit', '/api/v1/sources']) {
      expect((await apiRequest(playwright, token, 'GET', path)).status, path).toBe(403)
    }
    expect((await apiRequest(playwright, token, 'POST', '/api/v1/incidents', {})).status).toBe(403)
  })

  test('opening /login while signed in goes straight to the dashboard', async ({ page }) => {
    await signInVia(page, 'analyst', acct('viewer'))
    await expectPath(page, '/dashboard')
    await page.goto('/login')
    await expectPath(page, '/dashboard')
  })
})

test.describe('[real backend] administrator', () => {
  test('signs in on /login/admin, lands on Administration, restores after reload, signs out', async ({
    page,
    playwright,
  }) => {
    const user = acct('admin')
    await signInVia(page, 'admin', user)
    await expectPath(page, '/admin')
    await expect(page.getByRole('heading', { level: 1, name: 'Administration' })).toBeVisible()
    await expect(page.getByRole('link', { name: /^Audit/ })).toBeVisible()
    await expectNoWebStorage(page)

    await page.goto('/audit') // admin-only page, real data
    await expect(page.getByRole('heading', { level: 1, name: 'Audit' })).toBeVisible()
    await page.reload()
    await expect(page.getByRole('heading', { level: 1, name: 'Audit' })).toBeVisible()

    const { token } = await apiLogin(playwright, user)
    for (const path of ['/api/v1/users', '/api/v1/audit', '/api/v1/api-keys', '/api/v1/sources']) {
      expect((await apiRequest(playwright, token, 'GET', path)).status, path).toBe(200)
    }

    await page.getByRole('button', { name: 'Sign out' }).click()
    await expectPath(page, '/login/admin') // an administrator returns to their own entrance
    await expect(page.getByText('You have been signed out.')).toBeVisible()
    expect(await hasRefreshCookie(page)).toBe(false)
  })

  test('an administrator may also sign in on /login and lands on Administration', async ({
    page,
  }) => {
    await signInVia(page, 'analyst', acct('admin'))
    await expectPath(page, '/admin')
  })
})

test.describe('[real backend] wrong portal', () => {
  for (const key of ['analyst', 'viewer'] as const) {
    test(`a ${key} signing in on /login/admin is signed out and the refresh family is revoked`, async ({
      page,
      playwright,
    }) => {
      const user = acct(key)
      await page.goto('/login/admin')
      await fillCredentials(page, user.username, user.password)
      const loginResponse = page.waitForResponse(
        (r) => r.url().endsWith('/api/v1/auth/login') && r.request().method() === 'POST',
      )
      const logoutResponse = page.waitForResponse(
        (r) => r.url().endsWith('/api/v1/auth/logout') && r.request().method() === 'POST',
      )
      await page.getByRole('button', { name: submitName('admin'), exact: true }).click()
      const login = await loginResponse
      expect(login.status()).toBe(200)
      const cookie = refreshCookieFrom(await login.headersArray())
      expect(cookie, 'the real server started a refresh family').not.toBeNull()
      const logout = await logoutResponse
      expect(logout.status()).toBe(204)
      expect(logout.request().headers()['x-requested-with']).toBe('soc-lite')

      await expect(page.getByRole('alert')).toContainText('does not have administrator access')
      await expect(page.getByRole('alert')).toContainText('signed out')
      await expect(page.getByRole('alert')).not.toContainText('could not confirm')
      await expectPath(page, '/login/admin')
      await expectStandalone(page)
      expect(await hasRefreshCookie(page)).toBe(false)
      await expectNoWebStorage(page)

      // The server really revoked it: the cookie value the login issued is now refused.
      const reuse = await refreshWith(playwright, cookie ?? '')
      expect(reuse.status).toBe(401)
    })
  }

  test('the server recorded the logout for that account in the audit log', async ({
    page,
    playwright,
  }) => {
    const user = acct('analyst')
    await page.goto('/login/admin')
    await fillCredentials(page, user.username, user.password)
    await page.getByRole('button', { name: submitName('admin'), exact: true }).click()
    await expect(page.getByRole('alert')).toContainText('does not have administrator access')
    const admin = await apiLogin(playwright, acct('admin'))
    const users = (await apiRequest(playwright, admin.token, 'GET', '/api/v1/users')).body as {
      items: { id: string; username: string }[]
    }
    const actor = users.items.find((u) => u.username === user.username)
    expect(actor).toBeDefined()
    const audit = (
      await apiRequest(
        playwright,
        admin.token,
        'GET',
        `/api/v1/audit?action=auth.logout&actor_id=${actor?.id ?? ''}`,
      )
    ).body as { items: unknown[] }
    expect(audit.items.length).toBeGreaterThan(0)
  })

  test('[injected fault] when the logout request fails, the page does not claim revocation and a retry really revokes', async ({
    page,
    playwright,
  }) => {
    const user = acct('analyst')
    await page.route('**/api/v1/auth/logout', (route) => route.abort('failed'))
    await page.goto('/login/admin')
    await fillCredentials(page, user.username, user.password)
    const loginResponse = page.waitForResponse(
      (r) => r.url().endsWith('/api/v1/auth/login') && r.request().method() === 'POST',
    )
    await page.getByRole('button', { name: submitName('admin'), exact: true }).click()
    const cookie = refreshCookieFrom(await (await loginResponse).headersArray())
    expect(cookie).not.toBeNull()

    const alert = page.getByRole('alert')
    await expect(alert).toContainText('could not confirm')
    await expect(alert).not.toContainText('you have been signed out')
    await expect(usernameField(page)).toHaveCount(0) // no way to sign in on top of a live session
    await expectStandalone(page)

    // The warning is TRUE: the real server still honours that refresh family (and rotates it).
    const alive = await refreshWith(playwright, cookie ?? '')
    expect(alive.status).toBe(200)
    expect(alive.next).not.toBeNull()

    await page.unroute('**/api/v1/auth/logout')
    await page.getByRole('button', { name: 'Try sign-out again' }).click()
    await expect(page.getByRole('alert')).toContainText('signed out')
    await expect(usernameField(page)).toBeVisible()
    await expect(passwordField(page)).toBeVisible()

    // Now it is really revoked, including the rotated token from the check above.
    expect((await refreshWith(playwright, alive.next ?? '')).status).toBe(401)
  })
})

test.describe('[real backend] session expiry', () => {
  /** An administrator ends another account's sessions by deactivating it, then restores it. */
  async function setActive(
    playwright: Parameters<typeof apiLogin>[0],
    adminToken: string,
    username: string,
    active: boolean,
  ) {
    const list = (await apiRequest(playwright, adminToken, 'GET', '/api/v1/users')).body as {
      items: { id: string; username: string }[]
    }
    const target = list.items.find((u) => u.username === username)
    expect(target).toBeDefined()
    const res = await apiRequest(
      playwright,
      adminToken,
      'PATCH',
      `/api/v1/users/${target?.id ?? ''}`,
      {
        is_active: active,
      },
    )
    expect(res.status).toBe(200)
    // The server rejects any token issued in the same whole second as a reactivation (fail
    // closed, `tokens_valid_from`), so give the clock a moment before anyone signs in again.
    if (active) await new Promise((resolve) => setTimeout(resolve, 1100))
  }

  test('an analyst whose session ends is told so, and the same analyst resumes the page; another user does not', async ({
    page,
    playwright,
  }) => {
    const user = acct('expiry_analyst')
    await signInVia(page, 'analyst', user)
    await expectPath(page, '/dashboard')
    const admin = await apiLogin(playwright, acct('admin'))
    await setActive(playwright, admin.token, user.username, false)

    await page.getByRole('link', { name: 'Events' }).click() // the next API call is refused
    await expectPath(page, '/login')
    await expect(page.getByText('Your session has ended. Sign in again to continue.')).toBeVisible()
    await expectStandalone(page)
    await expectNoWebStorage(page)

    // A different person signing in here does not inherit the Events page.
    await fillCredentials(page, acct('analyst2').username, acct('analyst2').password)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expectPath(page, '/dashboard')
    await page.getByRole('button', { name: 'Sign out' }).click()

    // Repeat the expiry for the first account and let the SAME person return.
    await setActive(playwright, admin.token, user.username, true)
    await signInVia(page, 'analyst', user)
    await expectPath(page, '/dashboard')
    await setActive(playwright, admin.token, user.username, false)
    await page.getByRole('link', { name: 'Events' }).click()
    await expect(page.getByText('Your session has ended. Sign in again to continue.')).toBeVisible()
    await setActive(playwright, admin.token, user.username, true)
    await fillCredentials(page, user.username, user.password)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expectPath(page, '/events')
  })

  test('an administrator whose session ends on their next request returns to the administrator sign-in and resumes', async ({
    page,
    playwright,
  }) => {
    // The administration pages also receive live updates: a write is pushed to the open page,
    // which refetches and finds out about the deactivation on its own within a few hundred
    // milliseconds (see the next test). That would race this test's click, so the live stream
    // is blocked here; everything else is the real server. This test is about the CLICK path:
    // the first request after the account was deactivated gets a real 401.
    await page.route('**/api/v1/stream', (route) => route.abort())
    const user = acct('expiry_admin')
    await signInVia(page, 'admin', user)
    await expectPath(page, '/admin')
    const actor = await apiLogin(playwright, acct('admin'))
    await setActive(playwright, actor.token, user.username, false)

    await page.getByRole('link', { name: /^Audit/ }).click()
    await expectPath(page, '/login/admin')
    await expect(page.getByText('Your session has ended. Sign in again to continue.')).toBeVisible()
    await expect(
      page.getByRole('heading', { level: 1, name: 'Administrator sign-in' }),
    ).toBeVisible()
    await expectStandalone(page)

    await setActive(playwright, actor.token, user.username, true)
    await fillCredentials(page, user.username, user.password)
    await page.getByRole('button', { name: submitName('admin'), exact: true }).click()
    await expectPath(page, '/audit') // same administrator: resumes where they were
  })

  test('an administrator whose account is deactivated while a page is open is signed out by the page itself and resumes', async ({
    page,
    playwright,
  }) => {
    // No click: the deactivation is pushed to the open page, its refetch gets a real 401, the
    // refresh is refused, and the session ends at once. Measured at about 270 ms; waited for
    // by assertion, never by a fixed delay.
    const user = acct('expiry_admin')
    await signInVia(page, 'admin', user)
    await expectPath(page, '/admin')
    const actor = await apiLogin(playwright, acct('admin'))
    await setActive(playwright, actor.token, user.username, false)

    await expectPath(page, '/login/admin')
    await expect(page.getByText('Your session has ended. Sign in again to continue.')).toBeVisible()
    await expect(
      page.getByRole('heading', { level: 1, name: 'Administrator sign-in' }),
    ).toBeVisible()
    await expectStandalone(page)

    await setActive(playwright, actor.token, user.username, true)
    await fillCredentials(page, user.username, user.password)
    await page.getByRole('button', { name: submitName('admin'), exact: true }).click()
    await expectPath(page, '/admin') // the page they were on when the session ended
  })
})

test.describe('[real backend] signed-in not-found', () => {
  test('keeps the application shell for a signed-in user', async ({ page }) => {
    await signInVia(page, 'analyst', acct('analyst'))
    await expectPath(page, '/dashboard')
    await page.goto('/no/such/page')
    await expect(page.getByRole('heading', { level: 1, name: 'Page not found' })).toBeVisible()
    await expect(page.getByRole('navigation', { name: 'Primary' })).toBeVisible()
    await expect(page.getByRole('link', { name: 'Go to sign in' })).toHaveCount(0)
  })
})
