import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'

/** Default handlers: a healthy backend. Tests override per case with `server.use(...)`. */
export const handlers = [
  // Signed-out by default: there is no refresh cookie, so a reload cannot restore a session.
  http.post('*/api/v1/auth/refresh', () =>
    HttpResponse.json({ type: 'about:blank', title: 'Unauthorized', status: 401 }, { status: 401 }),
  ),
  http.post('*/api/v1/auth/logout', () => new HttpResponse(null, { status: 204 })),
  http.get('*/api/v1/ml/status', () =>
    HttpResponse.json({
      enabled: false,
      running: false,
      advisory_only: true,
      model: null,
      last_run: null,
      feedback: {
        total: 0,
        true_positive: 0,
        false_positive: 0,
        unsure: 0,
        precision: null,
        minimum_judged_for_precision: 20,
        note: 'No verdicts yet.',
      },
      notice: 'Machine-learning alerts are advisory.',
    }),
  ),
  http.get('*/api/v1/health', () =>
    HttpResponse.json({ status: 'ok', service: 'SOC-Lite', version: '0.1.0' }),
  ),
]

/** Node-only API mock for tests. It is never bundled or started in the browser. */
export const server = setupServer(...handlers)
