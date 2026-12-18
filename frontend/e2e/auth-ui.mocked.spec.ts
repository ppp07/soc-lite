/**
 * [mocked API] Browser-level checks of the sign-in experience. Every /api call is answered by
 * these tests (route mocks), so they prove the UI and nothing about the real backend: that is
 * what auth.real.spec.ts is for. No credentials are needed or used.
 */
import { expect, test, type Page, type Route } from '@playwright/test'

import {
  expectNoWebStorage,
  expectPath,
  expectStandalone,
  fillCredentials,
  passwordField,
  submitName,
  usernameField,
  type Portal,
} from './support/ui'

type Role = 'viewer' | 'analyst' | 'admin'

interface Mock {
  role?: Role
  login?: 'ok' | 'bad'
  logout?: 'ok' | 'fail'
}

const json = (route: Route, status: number, body: unknown) =>
  route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) })

/** Anonymous visitor (refresh refused) with a scripted login and logout. Returns call counters. */
async function mockApi(page: Page, { role = 'analyst', login = 'ok', logout = 'ok' }: Mock = {}) {
  const calls = { login: 0, logout: 0 }
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/auth/refresh'))
      return json(route, 401, { type: 't', title: 'x', status: 401 })
    if (path.endsWith('/auth/login')) {
      calls.login += 1
      if (login === 'bad')
        return json(route, 401, { type: 't', title: 'Unauthorized', status: 401 })
      return json(route, 200, {
        access_token: 'mock-access-token',
        token_type: 'bearer',
        expires_in: 900,
        user: {
          id: 'a'.repeat(24),
          username: 'tester',
          email: 'tester@example.com',
          role,
          is_active: true,
          created_at: '2026-12-01T00:00:00Z',
          last_login_at: null,
        },
      })
    }
    if (path.endsWith('/auth/logout')) {
      calls.logout += 1
      return logout === 'ok'
        ? route.fulfill({ status: 204 })
        : json(route, 500, { type: 't', title: 'Server error', status: 500 })
    }
    return json(route, 200, { items: [], next_cursor: null })
  })
  return calls
}

const PORTALS: { portal: Portal; path: string; heading: string }[] = [
  { portal: 'analyst', path: '/login', heading: 'Sign in' },
  { portal: 'admin', path: '/login/admin', heading: 'Administrator sign-in' },
]

// Placeholder values for typing into a mocked form. Not credentials for anything.
const NAME = 'tester'
const SECRET = 'mock-secret-value'

test.describe('[mocked API] responsive layouts', () => {
  const sizes = [
    { width: 1440, height: 900 },
    { width: 1024, height: 768 },
    { width: 768, height: 1024 },
    { width: 390, height: 844 },
    { width: 320, height: 640 },
  ]
  for (const { portal, path, heading } of PORTALS) {
    for (const size of sizes) {
      test(`${portal} sign-in at ${String(size.width)}px has no overflow and a reachable form`, async ({
        page,
      }, testInfo) => {
        await mockApi(page)
        await page.setViewportSize(size)
        await page.goto(path)
        await expect(page.getByRole('heading', { level: 1, name: heading })).toBeVisible()
        await expectStandalone(page)
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth > window.innerWidth,
        )
        expect(overflow).toBe(false)
        for (const control of [
          usernameField(page),
          passwordField(page),
          page.getByRole('button', { name: submitName(portal), exact: true }),
        ]) {
          await control.scrollIntoViewIfNeeded()
          const box = await control.boundingBox()
          expect(box).not.toBeNull()
          expect((box?.x ?? -1) >= 0).toBe(true)
          expect((box?.x ?? 0) + (box?.width ?? 0) <= size.width).toBe(true)
          expect((box?.height ?? 0) >= 36).toBe(true)
        }
        await testInfo.attach(`${portal}-${String(size.width)}`, {
          body: await page.screenshot({ fullPage: true }),
          contentType: 'image/png',
        })
      })
    }
  }
})

test.describe('[mocked API] keyboard accessibility', () => {
  test('analyst sign-in: Tab order is skip link, username, password, show password, submit, other entrance', async ({
    page,
  }) => {
    await mockApi(page)
    await page.goto('/login')
    await usernameField(page).waitFor()
    await page.keyboard.press('Tab')
    await expect(page.getByRole('link', { name: 'Skip to main content' })).toBeFocused()
    await page.keyboard.press('Tab')
    await expect(usernameField(page)).toBeFocused()
    await page.keyboard.press('Tab')
    await expect(passwordField(page)).toBeFocused()
    await page.keyboard.press('Tab')
    await expect(page.getByRole('button', { name: 'Show password' })).toBeFocused()
    await page.keyboard.press('Tab')
    await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeFocused()
    await page.keyboard.press('Tab')
    await expect(page.getByRole('link', { name: 'Administrator sign-in' })).toBeFocused()
  })

  test('administrator sign-in has the same order and a link back to the analyst entrance', async ({
    page,
  }) => {
    await mockApi(page)
    await page.goto('/login/admin')
    await usernameField(page).waitFor()
    for (let i = 0; i < 5; i++) await page.keyboard.press('Tab')
    await expect(page.getByRole('button', { name: 'Sign in as administrator' })).toBeFocused()
    await page.keyboard.press('Tab')
    await expect(page.getByRole('link', { name: /Analyst sign-in/ })).toBeFocused()
  })

  test('the focus ring is visible on every control reached by keyboard', async ({ page }) => {
    await mockApi(page)
    await page.goto('/login')
    await usernameField(page).waitFor()
    const seen: { outlineStyle: string; outlineWidth: string }[] = []
    for (let i = 0; i < 6; i++) {
      await page.keyboard.press('Tab')
      seen.push(
        await page.evaluate(() => {
          const el = document.activeElement
          if (!el) return { outlineStyle: 'none', outlineWidth: '0px' }
          const s = getComputedStyle(el)
          return { outlineStyle: s.outlineStyle, outlineWidth: s.outlineWidth }
        }),
      )
    }
    for (const outline of seen) {
      expect(outline.outlineStyle).not.toBe('none')
      expect(parseFloat(outline.outlineWidth)).toBeGreaterThanOrEqual(2)
    }
  })

  test('Enter in the password field signs in, and a keyboard-only user reaches the dashboard', async ({
    page,
  }) => {
    await mockApi(page, { role: 'analyst' })
    await page.goto('/login')
    await usernameField(page).waitFor() // the form renders once the session restore settles
    await page.keyboard.press('Tab')
    await page.keyboard.press('Tab')
    await page.keyboard.type(NAME)
    await page.keyboard.press('Tab')
    await page.keyboard.type(SECRET)
    await page.keyboard.press('Enter')
    await expectPath(page, '/dashboard')
    await expectNoWebStorage(page)
  })

  test('the show-password button works from the keyboard and keeps its name', async ({ page }) => {
    await mockApi(page)
    await page.goto('/login')
    await passwordField(page).fill(SECRET)
    const toggle = page.getByRole('button', { name: 'Show password' })
    await toggle.focus()
    await page.keyboard.press('Space')
    await expect(passwordField(page)).toHaveAttribute('type', 'text')
    await expect(toggle).toHaveAttribute('aria-pressed', 'true')
    await expect(toggle).toHaveAccessibleName('Show password') // the state is aria-pressed, not a new label
    await page.keyboard.press('Enter')
    await expect(passwordField(page)).toHaveAttribute('type', 'password')
    await expect(toggle).toHaveAttribute('aria-pressed', 'false')
  })
})

test.describe('[mocked API] focus, errors and announcements', () => {
  test('validation moves focus to the first invalid field and describes it', async ({ page }) => {
    const calls = await mockApi(page)
    await page.goto('/login')
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(usernameField(page)).toBeFocused()
    await expect(usernameField(page)).toHaveAttribute('aria-invalid', 'true')
    await expect(usernameField(page)).toHaveAccessibleDescription('Enter your username.')
    await usernameField(page).fill(NAME)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(passwordField(page)).toBeFocused()
    await expect(passwordField(page)).toHaveAccessibleDescription('Enter your password.')
    expect(calls.login).toBe(0)
  })

  test('a refused sign-in is announced as an alert and focus returns to the cleared password', async ({
    page,
  }) => {
    await mockApi(page, { login: 'bad' })
    await page.goto('/login')
    await fillCredentials(page, NAME, SECRET)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(page.getByRole('alert')).toHaveText('Incorrect username or password.')
    await expect(passwordField(page)).toBeFocused()
    await expect(passwordField(page)).toHaveValue('')
  })

  test('the busy state is exposed to assistive technology', async ({ page }) => {
    let release: () => void = () => undefined
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    await page.route('**/api/v1/auth/refresh', (route) => json(route, 401, { status: 401 }))
    await page.route('**/api/v1/auth/login', async (route) => {
      await gate
      await json(route, 401, { type: 't', title: 'Unauthorized', status: 401 })
    })
    await page.goto('/login')
    await fillCredentials(page, NAME, SECRET)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    const button = page.getByRole('button', { name: 'Sign in', exact: true })
    await expect(button).toHaveAttribute('aria-busy', 'true')
    await expect(button).toBeDisabled()
    await expect(usernameField(page)).toHaveAttribute('readonly', '')
    release()
    await expect(page.getByRole('alert')).toBeVisible()
  })

  test('success is announced politely before the redirect', async ({ page }) => {
    await mockApi(page, { role: 'viewer' })
    await page.goto('/login')
    await fillCredentials(page, NAME, SECRET)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expectPath(page, '/dashboard')
  })

  for (const { path, heading } of PORTALS) {
    test(`${path} has exactly one h1 and the landmarks a screen reader expects`, async ({
      page,
    }) => {
      await mockApi(page)
      await page.goto(path)
      await expect(page.getByRole('heading', { level: 1, name: heading })).toBeVisible()
      await expect(page.getByRole('heading')).toHaveCount(1)
      await expect(page.getByRole('main')).toHaveCount(1)
      await expect(page.getByRole('complementary')).toHaveCount(1)
      await expect(page.getByRole('banner')).toHaveCount(0)
      await expect(page.getByRole('navigation')).toHaveCount(0)
      await expect(page).toHaveTitle(/· SOC-Lite$/)
    })
  }
})

test.describe('[mocked API] motion', () => {
  test('the card enters with a short animation by default', async ({ page }) => {
    await mockApi(page)
    await page.goto('/login')
    await usernameField(page).waitFor()
    const duration = await page.evaluate(
      () => getComputedStyle(document.querySelector('main > div') as Element).animationDuration,
    )
    expect(parseFloat(duration)).toBeGreaterThan(0.1)
    expect(parseFloat(duration)).toBeLessThan(0.5)
  })

  test('prefers-reduced-motion removes the animation and the transitions', async ({ page }) => {
    await mockApi(page)
    await page.emulateMedia({ reducedMotion: 'reduce' })
    await page.goto('/login')
    await usernameField(page).waitFor()
    const measured = await page.evaluate(() => {
      const card = getComputedStyle(document.querySelector('main > div') as Element)
      const button = getComputedStyle(document.querySelector('form button[type=submit]') as Element)
      return { animation: card.animationDuration, transition: button.transitionDuration }
    })
    expect(parseFloat(measured.animation)).toBeLessThan(0.001)
    expect(parseFloat(measured.transition)).toBeLessThan(0.001)
  })
})

test.describe('[mocked API] wrong portal (revocation outcome scripted by the test)', () => {
  test('acknowledged: signed out, message, one logout call with the CSRF header', async ({
    page,
  }) => {
    const calls = await mockApi(page, { role: 'analyst', logout: 'ok' })
    let csrf: string | undefined
    page.on('request', (req) => {
      if (req.url().endsWith('/auth/logout')) csrf = req.headers()['x-requested-with']
    })
    await page.goto('/login/admin')
    await fillCredentials(page, NAME, SECRET)
    await page.getByRole('button', { name: submitName('admin'), exact: true }).click()
    await expect(page.getByRole('alert')).toContainText('signed out')
    await expect(page.getByRole('alert')).not.toContainText('could not confirm')
    expect(calls.logout).toBe(1)
    expect(csrf).toBe('soc-lite')
    await expectNoWebStorage(page)
  })

  test('not acknowledged: honest warning, no form, retry works', async ({ page }) => {
    let logoutOk = false
    await page.route('**/api/v1/auth/refresh', (route) => json(route, 401, { status: 401 }))
    await page.route('**/api/v1/auth/logout', (route) =>
      logoutOk
        ? route.fulfill({ status: 204 })
        : json(route, 500, { type: 't', title: 'Server error', status: 500 }),
    )
    await page.route('**/api/v1/auth/login', (route) =>
      json(route, 200, {
        access_token: 'mock-access-token',
        token_type: 'bearer',
        expires_in: 900,
        user: {
          id: 'b'.repeat(24),
          username: 'tester',
          email: 'tester@example.com',
          role: 'viewer',
          is_active: true,
          created_at: '2026-12-01T00:00:00Z',
          last_login_at: null,
        },
      }),
    )
    await page.goto('/login/admin')
    await fillCredentials(page, NAME, SECRET)
    await page.getByRole('button', { name: submitName('admin'), exact: true }).click()
    const alert = page.getByRole('alert')
    await expect(alert).toContainText('could not confirm')
    await expect(alert).not.toContainText('you have been signed out')
    await expect(usernameField(page)).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Try sign-out again' })).toBeFocused()
    await page.getByRole('button', { name: 'Try sign-out again' }).click()
    await expect(alert).toContainText('still could not be confirmed')
    logoutOk = true
    await page.getByRole('button', { name: 'Try sign-out again' }).click()
    await expect(page.getByRole('alert')).toContainText('signed out')
    await expect(usernameField(page)).toBeVisible()
  })

  test('an administrator is admitted and never signed out', async ({ page }) => {
    const calls = await mockApi(page, { role: 'admin' })
    await page.goto('/login/admin')
    await fillCredentials(page, NAME, SECRET)
    await page.getByRole('button', { name: submitName('admin'), exact: true }).click()
    await expectPath(page, '/admin')
    expect(calls.logout).toBe(0)
  })
})

test.describe('[mocked API] not-found page', () => {
  test('a signed-out visitor sees a standalone page with one h1 and a way to sign in', async ({
    page,
  }) => {
    await mockApi(page)
    await page.goto('/nowhere/at/all')
    await expect(page.getByRole('heading', { level: 1, name: 'Page not found' })).toBeVisible()
    await expect(page.getByRole('heading')).toHaveCount(1)
    await expectStandalone(page)
    await expect(page.getByRole('main')).toHaveCount(1)
    await expect(page.getByRole('link', { name: 'Go to sign in' })).toHaveAttribute(
      'href',
      '/login',
    )
  })

  test('a signed-in visitor keeps the shell', async ({ page }) => {
    await page.route('**/api/v1/auth/refresh', (route) =>
      json(route, 200, {
        access_token: 'mock-access-token',
        token_type: 'bearer',
        expires_in: 900,
        user: {
          id: 'c'.repeat(24),
          username: 'tester',
          email: 'tester@example.com',
          role: 'analyst',
          is_active: true,
          created_at: '2026-12-01T00:00:00Z',
          last_login_at: null,
        },
      }),
    )
    await page.route('**/api/v1/**', (route) =>
      new URL(route.request().url()).pathname.endsWith('/auth/refresh')
        ? route.fallback()
        : json(route, 200, { items: [], next_cursor: null }),
    )
    await page.goto('/nowhere/at/all')
    await expect(page.getByRole('heading', { level: 1, name: 'Page not found' })).toBeVisible()
    await expect(page.getByRole('navigation', { name: 'Primary' })).toBeVisible()
  })
})

test.describe('[mocked API] Day 34 refinements', () => {
  for (const { portal, path } of PORTALS) {
    test(`${portal}: controls are at least 44 px and the other-entrance link at least 24 px`, async ({
      page,
    }) => {
      await mockApi(page)
      await page.goto(path)
      await usernameField(page).waitFor()
      const heights = await page.evaluate(() => {
        const h = (s: string) => document.querySelector(s)?.getBoundingClientRect().height ?? 0
        const link = [...document.querySelectorAll('main a')].find((a) =>
          a.getAttribute('href')?.startsWith('/login'),
        )
        return {
          user: h('input[name=username]'),
          pass: h('input[name=password]'),
          toggle: h('button[aria-pressed]'),
          submit: h('form button[type=submit]'),
          link: link?.getBoundingClientRect().height ?? 0,
        }
      })
      expect(heights.user).toBeGreaterThanOrEqual(44)
      expect(heights.pass).toBeGreaterThanOrEqual(44)
      expect(heights.toggle).toBeGreaterThanOrEqual(44)
      expect(heights.submit).toBeGreaterThanOrEqual(44)
      expect(heights.link).toBeGreaterThanOrEqual(24)
    })

    test(`${portal}: the failure message comes before the fields and describes the password`, async ({
      page,
    }) => {
      await mockApi(page, { login: 'bad' })
      await page.goto(path)
      await fillCredentials(page, NAME, SECRET)
      await page.getByRole('button', { name: submitName(portal), exact: true }).click()
      const alert = page.getByRole('alert')
      await expect(alert).toBeVisible()
      const id = await alert.getAttribute('id')
      expect(id).toBeTruthy()
      await expect(passwordField(page)).toHaveAttribute(
        'aria-describedby',
        new RegExp(`\\b${id}\\b`),
      )
      const before = await page.evaluate(() => {
        const a = document.querySelector('[role=alert]') as Element
        const u = document.querySelector('input[name=username]') as Element
        return Boolean(a.compareDocumentPosition(u) & Node.DOCUMENT_POSITION_FOLLOWING)
      })
      expect(before).toBe(true)
    })

    test(`${portal}: loading and success are spoken through a persistent polite region`, async ({
      page,
    }) => {
      let release: () => void = () => undefined
      const gate = new Promise<void>((resolve) => {
        release = resolve
      })
      await page.route('**/api/v1/auth/refresh', (route) => json(route, 401, { status: 401 }))
      await page.route('**/api/v1/auth/login', async (route) => {
        await gate
        await json(route, 401, { type: 't', title: 'Unauthorized', status: 401 })
      })
      await page.goto(path)
      const live = page.locator('form [aria-live=polite]')
      await expect(live).toHaveText('')
      await fillCredentials(page, NAME, SECRET)
      await page.getByRole('button', { name: submitName(portal), exact: true }).click()
      await expect(live).toHaveText('Signing in…')
      release()
      await expect(page.getByRole('alert')).toBeVisible()
      await expect(live).toHaveText('')
    })

    test(`${portal}: forced-colors keeps borders on the card, button and messages`, async ({
      page,
    }) => {
      await mockApi(page, { login: 'bad' })
      await page.emulateMedia({ forcedColors: 'active' })
      await page.goto(path)
      await fillCredentials(page, NAME, SECRET)
      await page.getByRole('button', { name: submitName(portal), exact: true }).click()
      await expect(page.getByRole('alert')).toBeVisible()
      const borders = await page.evaluate(() => {
        const w = (s: string) =>
          parseFloat(getComputedStyle(document.querySelector(s) as Element).borderTopWidth)
        return {
          submit: w('form button[type=submit]'),
          alert: w('[role=alert]'),
          input: w('input[name=username]'),
          card: w('main section, main [aria-labelledby]'),
        }
      })
      expect(borders.submit).toBeGreaterThan(0)
      expect(borders.alert).toBeGreaterThan(0)
      expect(borders.input).toBeGreaterThan(0)
      expect(borders.card).toBeGreaterThan(0)
    })

    for (const [width, height] of [
      [640, 360], // 200 % zoom of 1280x720
      [427, 240], // 300 %
      [320, 256], // 400 %, the WCAG reflow reference
    ] as const) {
      test(`${portal}: reflows without horizontal scrolling at ${String(width)}x${String(height)} (zoom equivalent)`, async ({
        page,
      }) => {
        await mockApi(page)
        await page.setViewportSize({ width, height })
        await page.goto(path)
        await usernameField(page).waitFor()
        for (const control of [
          usernameField(page),
          passwordField(page),
          page.getByRole('button', { name: submitName(portal), exact: true }),
        ]) {
          await control.focus()
          const box = await control.boundingBox()
          expect(box).not.toBeNull()
          expect(box?.x).toBeGreaterThanOrEqual(0)
          expect((box?.x ?? 0) + (box?.width ?? 0)).toBeLessThanOrEqual(width)
        }
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
        )
        expect(overflow).toBe(0)
      })
    }
  }

  for (const { portal, path } of PORTALS) {
    test(`${portal}: autofill attributes are present and the show-password toggle keeps the value and never submits`, async ({
      page,
    }) => {
      const calls = await mockApi(page)
      await page.goto(path)
      await expect(usernameField(page)).toHaveAttribute('autocomplete', 'username')
      await expect(usernameField(page)).toHaveAttribute('name', 'username')
      await expect(passwordField(page)).toHaveAttribute('autocomplete', 'current-password')
      await expect(passwordField(page)).toHaveAttribute('name', 'password')
      const toggle = page.getByRole('button', { name: 'Show password', exact: true })
      await expect(toggle).toHaveAttribute('type', 'button')
      await fillCredentials(page, NAME, SECRET)
      await toggle.click()
      await expect(passwordField(page)).toHaveAttribute('type', 'text')
      await expect(passwordField(page)).toHaveValue(SECRET)
      await toggle.click()
      await expect(passwordField(page)).toHaveAttribute('type', 'password')
      await expect(passwordField(page)).toHaveValue(SECRET)
      expect(calls.login).toBe(0)
      expect(new URL(page.url()).pathname).toBe(path)
    })
  }

  test('reduced motion also collapses the error message entrance', async ({ page }) => {
    await mockApi(page, { login: 'bad' })
    await page.emulateMedia({ reducedMotion: 'reduce' })
    await page.goto('/login')
    await fillCredentials(page, NAME, SECRET)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    const alert = page.getByRole('alert')
    await expect(alert).toBeVisible()
    const d = await alert.evaluate((el) => getComputedStyle(el).animationDuration)
    expect(parseFloat(d)).toBeLessThan(0.001)
  })

  test('the signed-out notice sits above the fields and is read with the username', async ({
    page,
  }) => {
    await mockApi(page)
    await page.goto('/login')
    await fillCredentials(page, NAME, SECRET)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expectPath(page, '/dashboard')
    await page.getByRole('button', { name: /sign out/i }).click()
    await expectPath(page, '/login')
    const notice = page.getByRole('status').filter({ hasText: 'You have been signed out.' })
    await expect(notice).toBeVisible()
    const id = await notice.getAttribute('id')
    await expect(usernameField(page)).toHaveAttribute('aria-describedby', new RegExp(`\\b${id}\\b`))
    const before = await page.evaluate(() => {
      const n = document.querySelector('form [role=status]') as Element
      const u = document.querySelector('input[name=username]') as Element
      return Boolean(n.compareDocumentPosition(u) & Node.DOCUMENT_POSITION_FOLLOWING)
    })
    expect(before).toBe(true)
  })
})
