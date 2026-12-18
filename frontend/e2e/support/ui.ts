import { expect, type Page } from '@playwright/test'

import type { Account } from './accounts'

export type Portal = 'analyst' | 'admin'

export const submitName = (portal: Portal) =>
  portal === 'admin' ? 'Sign in as administrator' : 'Sign in'

/** Exact names: "Password" must not also match the "Show password" button. */
export const usernameField = (page: Page) => page.getByLabel('Username', { exact: true })
export const passwordField = (page: Page) => page.getByLabel('Password', { exact: true })

export async function fillCredentials(page: Page, username: string, password: string) {
  await usernameField(page).fill(username)
  await passwordField(page).fill(password)
}

export async function signInVia(page: Page, portal: Portal, account: Account) {
  await page.goto(portal === 'admin' ? '/login/admin' : '/login')
  await fillCredentials(page, account.username, account.password)
  await page.getByRole('button', { name: submitName(portal), exact: true }).click()
}

export async function expectStandalone(page: Page) {
  await expect(page.getByRole('navigation', { name: 'Primary' })).toHaveCount(0)
  await expect(page.getByRole('banner')).toHaveCount(0)
  await expect(page.getByText('Sample data')).toHaveCount(0)
}

export async function expectPath(page: Page, pathname: string) {
  await expect.poll(() => new URL(page.url()).pathname).toBe(pathname)
}

/** Local web storage must never hold anything from a session. */
export async function expectNoWebStorage(page: Page) {
  const sizes = await page.evaluate(() => [localStorage.length, sessionStorage.length])
  expect(sizes).toEqual([0, 0])
}

/** The refresh cookie is HttpOnly: only the browser context can see whether it is present. */
export async function hasRefreshCookie(page: Page): Promise<boolean> {
  const cookies = await page.context().cookies()
  return cookies.some((c) => c.name === 'soc_refresh')
}
