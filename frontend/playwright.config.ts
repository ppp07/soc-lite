import { defineConfig, devices } from '@playwright/test'

/**
 * Two kinds of browser test, kept apart on purpose:
 *
 *   project "mocked"        every /api call is answered by the test (route mocks). Proves the
 *                           UI. Needs no backend. Test titles start with "[mocked API]".
 *   project "real-backend"  the real FastAPI app on a throwaway MongoDB, seeded accounts, real
 *                           cookies. Proves authentication and authorization end to end. Run it
 *                           with scripts/e2e-real-backend.sh. Titles start with "[real backend]".
 *
 * The real-backend project is skipped (never silently "passed") when no credentials are given.
 */
const webPort = Number(process.env.E2E_WEB_PORT ?? 5174)
// Where Vite proxies /api. Unset = a dead port, so a mocked run can never reach a real service.
// Optional: use an already-installed Chromium instead of the build this Playwright version pins
// (`npx playwright install chromium` is the normal route).
const chromiumPath = process.env.E2E_CHROMIUM_PATH
const launch = chromiumPath ? { launchOptions: { executablePath: chromiumPath } } : {}

const apiTarget = process.env.E2E_API_TARGET ?? 'http://127.0.0.1:9'

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [['list']],
  use: {
    baseURL: `http://localhost:${webPort}`,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    {
      name: 'mocked',
      testMatch: /.*\.mocked\.spec\.ts/,
      use: { ...devices['Desktop Chrome'], ...launch },
    },
    {
      name: 'real-backend',
      testMatch: /.*\.real\.spec\.ts/,
      use: { ...devices['Desktop Chrome'], ...launch },
    },
  ],
  webServer: {
    command: `npx vite --port ${webPort}`,
    url: `http://localhost:${webPort}/login`,
    reuseExistingServer: false,
    timeout: 60_000,
    env: { VITE_DEV_PROXY_TARGET: apiTarget },
  },
})
