import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { describe, expect, it } from 'vitest'

import { serveEvents } from './test/eventFixtures'
import {
  renderApp as renderSignedOut,
  renderSignedIn as renderApp,
  sessionResponse,
} from './test/renderApp'
import { server } from './test/server'
import { NAV_ITEMS, ROUTES, formatDocumentTitle } from './routes'

describe('routes', () => {
  it.each(NAV_ITEMS)('renders $title at $path', async ({ path, title }) => {
    renderApp(path)
    expect(await screen.findByRole('heading', { level: 1, name: title })).toBeInTheDocument()
    await waitFor(() => {
      expect(document.title).toBe(formatDocumentTitle(title))
    })
  })

  it('redirects / to the dashboard', async () => {
    const { router } = renderApp('/')
    expect(await screen.findByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible()
    expect(router.state.location.pathname).toBe('/dashboard')
  })

  it('shows the not-found page inside the shell for a signed-in user', async () => {
    renderApp('/definitely/not/here', { signedInAs: 'analyst' })
    expect(await screen.findByRole('heading', { level: 1, name: 'Page not found' })).toBeVisible()
    expect(document.title).toBe(formatDocumentTitle('Page not found'))
    // The shell is still there: navigation and a way home.
    expect(screen.getByRole('navigation', { name: 'Primary' })).toBeVisible()
    expect(screen.getByRole('link', { name: 'Back to the dashboard' })).toHaveAttribute(
      'href',
      '/dashboard',
    )
  })

  it('does not steal focus on the initial page load', async () => {
    renderApp('/alerts')
    await screen.findByRole('heading', { level: 1, name: 'Alerts' })
    expect(document.body).toHaveFocus()
  })

  it('moves focus to the new page heading after navigating', async () => {
    const user = userEvent.setup()
    renderApp('/dashboard')
    await screen.findByRole('heading', { level: 1, name: 'Dashboard' })
    await user.click(screen.getByRole('link', { name: 'Incidents' }))
    const heading = await screen.findByRole('heading', { level: 1, name: 'Incidents' })
    await waitFor(() => {
      expect(heading).toHaveFocus()
    })
  })

  it('keeps focus where it is when only the query string changes', async () => {
    serveEvents()
    const { router } = renderApp('/events')
    const heading = await screen.findByRole('heading', { level: 1, name: 'Events' })
    const field = await screen.findByLabelText('Path')
    field.focus()
    await router.navigate('/events?class=4')
    await waitFor(() => {
      expect(router.state.location.search).toBe('?class=4')
    })
    expect(heading).not.toHaveFocus()
    expect(field).toHaveFocus()
  })

  it('keeps browser history working (back and forward)', async () => {
    const user = userEvent.setup()
    const { router } = renderApp('/dashboard')
    await screen.findByRole('heading', { level: 1, name: 'Dashboard' })
    await user.click(screen.getByRole('link', { name: 'Alerts' }))
    await screen.findByRole('heading', { level: 1, name: 'Alerts' })
    await user.click(screen.getByRole('link', { name: 'Events' }))
    await screen.findByRole('heading', { level: 1, name: 'Events' })

    await router.navigate(-1)
    expect(await screen.findByRole('heading', { level: 1, name: 'Alerts' })).toBeVisible()
    await router.navigate(1)
    expect(await screen.findByRole('heading', { level: 1, name: 'Events' })).toBeVisible()
  })

  it('every nav item has a unique path and a planned-day note', () => {
    const paths = NAV_ITEMS.map((i) => i.path)
    expect(new Set(paths).size).toBe(paths.length)
    expect(Object.keys(ROUTES)).toHaveLength(10)
    for (const item of NAV_ITEMS) expect(item.planned).toMatch(/Day/)
  })
})

describe('not-found page for signed-out visitors', () => {
  it('stands alone: no sidebar, top bar or sample-data label, with a way to sign in', async () => {
    const { router } = renderSignedOut('/definitely/not/here')
    expect(await screen.findByRole('heading', { level: 1, name: 'Page not found' })).toBeVisible()
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1)
    expect(router.state.location.pathname).toBe('/definitely/not/here')
    expect(document.title).toBe(formatDocumentTitle('Page not found'))
    expect(screen.queryByRole('navigation', { name: 'Primary' })).not.toBeInTheDocument()
    expect(screen.queryByRole('banner')).not.toBeInTheDocument()
    expect(screen.queryByText('Sample data')).not.toBeInTheDocument()
    expect(screen.getByRole('main')).toBeVisible()
    expect(screen.getByRole('link', { name: 'Go to sign in' })).toHaveAttribute('href', '/login')
    expect(screen.getByRole('link', { name: 'Skip to main content' })).toHaveAttribute(
      'href',
      '#main',
    )
  })

  it('also covers unknown paths below the sign-in pages', async () => {
    renderSignedOut('/login/nowhere')
    expect(await screen.findByRole('heading', { level: 1, name: 'Page not found' })).toBeVisible()
    expect(screen.queryByRole('navigation', { name: 'Primary' })).not.toBeInTheDocument()
  })

  it('shows a loading state, not the not-found page, while a reload is resolved', async () => {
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
    renderSignedOut('/definitely/not/here')
    expect(await screen.findByRole('status')).toBeVisible()
    expect(screen.queryByRole('heading', { level: 1, name: 'Page not found' })).toBeNull()
    release()
    expect(await screen.findByRole('navigation', { name: 'Primary' })).toBeVisible()
  })

  it('keeps the shell for a signed-in user, for every role', async () => {
    renderApp('/definitely/not/here', { signedInAs: 'viewer' })
    expect(await screen.findByRole('heading', { level: 1, name: 'Page not found' })).toBeVisible()
    expect(screen.getByRole('navigation', { name: 'Primary' })).toBeVisible()
    expect(screen.queryByRole('link', { name: 'Go to sign in' })).not.toBeInTheDocument()
  })
})
