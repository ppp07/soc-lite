import { QueryClientProvider } from '@tanstack/react-query'
import { HttpResponse, http } from 'msw'
import { render } from '@testing-library/react'
import { createMemoryRouter } from 'react-router'
import { RouterProvider } from 'react-router/dom'

import type { DashboardDataSource } from '../api/dashboardSource'
import { createQueryClient } from '../api/queryClient'
import { AuthProvider } from '../features/auth/AuthProvider'
import { DashboardSourceContext } from '../features/dashboard/dataSource'
import { appRoutes } from '../router'
import type { Role } from '../api/schemas/workflow'
import { server } from './server'
import { setViewportWidth } from './shims'

/**
 * Route pages and chart chunks are lazy (`React.lazy`), and Vitest isolates modules per test
 * file, so the first test of every file that renders a route used to pay the cold on-demand
 * transform + import of those chunks inside its first `findBy*` wait (default 1 s). Measured:
 * DashboardPage alone ~190 ms idle, ~490 ms under CPU load; that, plus rendering and the mocked
 * network, intermittently overran the wait. Loading them once, before any test of the file runs,
 * removes that cold cost from the assertion window. Timeouts are untouched.
 * Top-level await: Vitest waits for it while collecting the file.
 */
await Promise.all(
  [
    ...Object.values(import.meta.glob('../features/*/*Page.tsx')),
    ...Object.values(import.meta.glob('../features/dashboard/components/*Chart*.tsx')),
    ...Object.values(import.meta.glob('../pages/*.tsx')),
  ].map((load) => load()),
)

export const DESKTOP = 1280
export const MOBILE = 390

interface RenderAppOptions {
  width?: number
  /** Inject a data source (e.g. a failing or empty one). Defaults to the instant sample source. */
  dashboardSource?: DashboardDataSource
  /** Start with a valid refresh cookie for this role (a reload of an existing session). */
  signedInAs?: Role
}

export const sessionResponse = (role: Role, token = 'restored-token', expires_in = 900) => ({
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

/** Render the real route table in a memory router at a given path and viewport width. */
export function renderApp(
  path = '/',
  { width = DESKTOP, dashboardSource, signedInAs }: RenderAppOptions = {},
) {
  if (signedInAs) {
    server.use(
      http.post('*/api/v1/auth/refresh', () => HttpResponse.json(sessionResponse(signedInAs))),
    )
  }
  setViewportWidth(width)
  const router = createMemoryRouter(appRoutes, { initialEntries: [path] })
  // A fresh client per render, with retries off, so one test never leaks cache into another.
  const queryClient = createQueryClient({ retry: false })
  const utils = render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <DashboardSourceContext value={dashboardSource ?? null}>
          <RouterProvider router={router} />
        </DashboardSourceContext>
      </AuthProvider>
    </QueryClientProvider>,
  )
  return { router, queryClient, ...utils }
}

/** The common case: a reload of an existing session (admin, so every page is reachable). */
export const renderSignedIn = (path = '/', options: RenderAppOptions = {}) =>
  renderApp(path, { signedInAs: 'admin', ...options })
