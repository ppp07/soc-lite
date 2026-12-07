// Day 19 browser walkthrough, run through `playwright-cli run-code` by day19_ui.sh.
// The wrapper substitutes the __PW_*__ placeholders from the 0600 lab state file into a temporary
// copy and deletes it afterwards, so no credential is ever stored in this file or printed.
// Real backend, real data: nothing is mocked. The request / approve / run flow is driven
// through the UI itself, by three different accounts (analyst, administrator, analyst).
async page => {
  const BASE = 'http://127.0.0.1:19080'
  const OUT = '__OUT_DIR__'
  const ACCOUNTS = {
    'demo-analyst': '__PW_ANALYST__',
    'demo-approver': '__PW_APPROVER__',
  }
  const shots = []
  const consoleErrors = []
  const dialogs = []
  const notes = {}
  page.on('console', (m) => {
    // The 401 from /auth/refresh on a cold load (no session cookie yet) is expected.
    if (m.type() === 'error' && !/401 \(Unauthorized\)/.test(m.text())) {
      consoleErrors.push(m.text().slice(0, 200))
    }
  })
  page.on('pageerror', (e) => consoleErrors.push('pageerror: ' + String(e.message).slice(0, 200)))
  page.on('dialog', async (d) => {
    dialogs.push(d.message())
    await d.dismiss()
  })

  async function settle(ms = 900) {
    await page.waitForTimeout(ms)
  }
  async function shot(name, full = false) {
    await settle()
    await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: full })
    shots.push(name)
  }
  async function go(path, headingRe) {
    await page.goto(BASE + path, { waitUntil: 'domcontentloaded' })
    await page.getByRole('heading', { level: 1 }).first().waitFor({ timeout: 15000 })
    if (headingRe) {
      const h = await page.getByRole('heading', { level: 1 }).first().innerText()
      if (!headingRe.test(h)) throw new Error(`expected heading ${headingRe} on ${path}, got "${h}"`)
    }
    await settle()
  }
  async function login(user) {
    await page.goto(BASE + '/login', { waitUntil: 'domcontentloaded' })
    await page.getByLabel('Username').waitFor()
    await page.getByLabel('Username').fill(user)
    await page.getByLabel('Password').fill(ACCOUNTS[user])
    await page.getByRole('button', { name: 'Sign in' }).click()
    // The app returns to the page you were on (deep link), else the dashboard.
    await page.waitForURL((url) => !/\/login/.test(url.pathname), { timeout: 20000 })
    await settle()
  }
  async function logout() {
    await page.getByRole('button', { name: 'Sign out' }).click()
    await page.waitForURL(/login/, { timeout: 15000 })
  }
  async function clickExpecting(locator, pathRe, expected) {
    // Click and require the API call it triggers to return the expected status; never carry on
    // after a refused action (a 409 here would mean the walkthrough used stale data).
    const [resp] = await Promise.all([
      page.waitForResponse((r) => r.request().method() === 'POST' && pathRe.test(r.url()), { timeout: 20000 }),
      locator.click(),
    ])
    if (resp.status() !== expected) {
      throw new Error(`${resp.request().method()} ${new URL(resp.url()).pathname} returned ${resp.status()}, expected ${expected}`)
    }
    notes.apiStatuses = [...(notes.apiStatuses || []), `${new URL(resp.url()).pathname.replace(/[0-9a-f]{24}/g, ':id')} ${resp.status()}`]
  }
  async function newestExecutionPath() {
    await go('/response', /Response/)
    const href = await page.evaluate(() => {
      const a = [...document.querySelectorAll('a')].find((x) =>
        /\/response\/executions\/[0-9a-f]{24}/.test(x.getAttribute('href') || ''),
      )
      return a ? a.getAttribute('href') : null
    })
    if (!href) throw new Error('no execution link on the Response page')
    return href
  }
  async function incidentPath() {
    await go('/incidents', /Incidents/)
    const href = await page.evaluate(() => {
      const a = [...document.querySelectorAll('a')].find((x) =>
        /\/incidents\/[0-9a-f]{24}/.test(x.getAttribute('href') || ''),
      )
      return a ? a.getAttribute('href') : null
    })
    if (!href) throw new Error('no incident link on the Incidents page')
    return href
  }

  // ---- desktop ---------------------------------------------------------------------------------
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto(BASE + '/login', { waitUntil: 'domcontentloaded' })
  await page.getByLabel('Username').waitFor()
  await shot('01-login-desktop')

  await login('demo-analyst')
  await go('/events', /Events/)
  await shot('02-events-desktop')
  await go('/rules', /Rules/)
  await shot('03-rules-desktop', true)
  await go('/sources', /Sources/)
  await shot('04-sources-desktop', true)
  await go('/incidents', /Incidents/)
  await shot('05-incidents-desktop')
  const incident = await incidentPath()
  notes.incident = incident
  await go(incident, /Incident details/)
  await shot('06-incident-detail-correlation-desktop', true)

  // Request a simulated run through the UI (an approval-gated playbook).
  await page.getByLabel('Playbook', { exact: true }).selectOption({ label: 'Suspected account compromise' })
  await page.getByLabel('Reason (optional)').fill('Day 19 walkthrough: account compromise suspected after brute force.')
  await shot('07-request-form-desktop')
  await clickExpecting(page.getByRole('button', { name: 'Request simulated run' }), /\/response\/incidents\/[0-9a-f]{24}\/executions$/, 201)
  await page.getByText(/Awaiting approval|Pending approval|pending/i).first().waitFor({ timeout: 15000 })
  await shot('08-request-pending-desktop', true)
  const analystSeesApprove = await page.getByRole('button', { name: 'Approve simulation' }).count()
  notes.analystSeesApproveOnIncident = analystSeesApprove
  await logout()

  // A different person, an administrator, approves.
  await login('demo-approver')
  const execPath = await newestExecutionPath()
  notes.execution = execPath
  await shot('09-response-list-desktop')
  await go(execPath, /./)
  await shot('10-execution-awaiting-approval-desktop', true)
  await clickExpecting(page.getByRole('button', { name: 'Approve simulation' }), /\/response\/executions\/[0-9a-f]{24}\/approve$/, 200)
  await page.getByRole('button', { name: 'Run simulation' }).waitFor({ timeout: 15000 }).catch(() => {})
  await shot('11-execution-approved-desktop', true)
  notes.approverSeesRunButton = await page.getByRole('button', { name: 'Run simulation' }).count()
  await logout()

  // The analyst runs it.
  await login('demo-analyst')
  await go(execPath, /./)
  await clickExpecting(page.getByRole('button', { name: 'Run simulation' }), /\/response\/executions\/[0-9a-f]{24}\/run$/, 200)
  await page.getByText(/Simulation finished|Completed/i).first().waitFor({ timeout: 30000 })
  await settle(1500)
  await shot('12-execution-completed-simulated-desktop', true)
  await go(incident, /Incident details/)
  await shot('13-incident-after-response-desktop', true)
  await logout()

  // Audit (administrator only).
  await login('demo-approver')
  await go('/audit', /Audit/)
  await shot('14-audit-desktop', true)
  await logout()

  // ---- mobile ----------------------------------------------------------------------------------
  await page.setViewportSize({ width: 390, height: 844 })
  await login('demo-approver')
  await go('/events', /Events/)
  await shot('15-events-mobile')
  await go('/incidents', /Incidents/)
  await shot('16-incidents-mobile')
  await go(incident, /Incident details/)
  await shot('17-incident-detail-mobile', true)
  await go(execPath, /./)
  await shot('18-execution-mobile', true)
  await go('/audit', /Audit/)
  await shot('19-audit-mobile')
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1)
  notes.mobileHorizontalOverflowOnAudit = overflow

  return { shots, notes, dialogs, consoleErrors }
}
