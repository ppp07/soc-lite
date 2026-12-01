import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'

/** Default handlers: a healthy backend. Tests override per case with `server.use(...)`. */
export const handlers = [
  // Signed-out by default: there is no refresh cookie, so a reload cannot restore a session.
  http.post('*/api/v1/auth/refresh', () =>
    HttpResponse.json({ type: 'about:blank', title: 'Unauthorized', status: 401 }, { status: 401 }),
  ),
  http.post('*/api/v1/auth/logout', () => new HttpResponse(null, { status: 204 })),
  http.get('*/api/v1/health', () =>
    HttpResponse.json({ status: 'ok', service: 'SOC-Lite', version: '0.1.0' }),
  ),
]

/** Node-only API mock for tests. It is never bundled or started in the browser. */
export const server = setupServer(...handlers)
