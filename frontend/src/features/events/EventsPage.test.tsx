import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { Role } from '../../api/schemas/workflow'
import {
  eventId,
  eventPage,
  makeEvent,
  makeEventDetail,
  serveEventDetail,
  serveEvents,
} from '../../test/eventFixtures'
import { renderApp } from '../../test/renderApp'
import { server } from '../../test/server'
import { resetSession } from '../../test/workflowFixtures'

afterEach(() => {
  resetSession()
  vi.restoreAllMocks()
})

const rows = [
  makeEvent({ id: eventId(1), description: 'GET /admin 404', severity: 'low' }),
  makeEvent({
    id: eventId(2),
    description: 'GET / 200',
    severity: 'info',
    outcome: 'success',
    source_ip: '198.51.100.7',
    metadata: { method: 'GET', path: '/', status_code: 200 },
  }),
  makeEvent({
    id: eventId(3),
    description: 'sudo failed',
    category: 'authentication',
    action: 'sudo_command',
    outcome: 'unknown',
    severity: 'critical',
    source_app: 'sudo',
  }),
]

const open = (path = '/events', role: Role = 'viewer') => renderApp(path, { signedInAs: role })
const table = () => screen.findByRole('table', { name: 'Events, newest first' })

describe('EventsPage: data', () => {
  it('sends a signed-out visitor to sign in and requests no events', async () => {
    const seen = serveEvents()
    const { router } = renderApp('/events')
    expect(await screen.findByLabelText('Username')).toBeVisible()
    expect(router.state.location.pathname).toBe('/login')
    expect(seen).toHaveLength(0)
  })

  it('lists events with severity (info included) and outcome as text, not colour alone', async () => {
    serveEvents(() => eventPage(rows))
    open()
    const t = within(await table())
    expect(t.getByText('Info')).toBeVisible() // the fifth severity
    expect(t.getByText('Low')).toBeVisible()
    expect(t.getByText('Critical')).toBeVisible()
    expect(t.getByText('Failure')).toBeVisible()
    expect(t.getByText('Success')).toBeVisible()
    expect(t.getByText('Unknown')).toBeVisible()
    expect(t.getByText('GET /admin 404')).toBeVisible()
    expect(t.getByText('sudo_command')).toBeVisible()
    expect(screen.queryByText('Sample data')).not.toBeInTheDocument()
  })

  it('requests newest first with the page size and no filter by default', async () => {
    const seen = serveEvents(() => eventPage(rows))
    open()
    await table()
    expect(seen[0]?.get('limit')).toBe('50')
    for (const key of ['from', 'to', 'method', 'status_code', 'path', 'cursor']) {
      expect(seen[0]?.has(key)).toBe(false)
    }
  })

  it('is read-only: no request but GET is ever made, and there are no write controls', async () => {
    const writes: string[] = []
    server.events.on('request:start', ({ request }) => {
      if (request.method !== 'GET' && !request.url.includes('/auth/')) writes.push(request.method)
    })
    serveEvents(() => eventPage(rows))
    const user = userEvent.setup()
    open()
    await table()
    await user.click(
      screen.getAllByRole('button', { name: /View event details/ })[0] as HTMLElement,
    )
    server.events.removeAllListeners()
    expect(writes).toEqual([])
    const names = screen
      .getAllByRole('button')
      .map((b) => b.getAttribute('aria-label') ?? b.textContent ?? '')
    expect(names.join('|')).not.toMatch(/delete|edit|save|create|acknowledge|assign|resolve/i)
  })
})

describe('EventsPage: states', () => {
  it('shows a loading state, then the table', async () => {
    serveEvents(() => eventPage(rows))
    open()
    expect(await screen.findByText('Loading events…')).toBeInTheDocument()
    await table()
    expect(screen.queryByText('Loading events…')).not.toBeInTheDocument()
  })

  it('explains an empty store and an empty filtered result differently', async () => {
    serveEvents(() => eventPage([]))
    const user = userEvent.setup()
    open()
    expect(await screen.findByText('No events yet')).toBeVisible()
    await user.selectOptions(screen.getByLabelText('Time range'), '1h')
    expect(await screen.findByText('No events match these filters')).toBeVisible()
  })

  it('shows an error with the request id and recovers on retry', async () => {
    let calls = 0
    serveEvents(() => {
      calls += 1
      return calls === 1
        ? HttpResponse.json(
            { type: 'about:blank', title: 'Server Error', status: 500 },
            { status: 500, headers: { 'X-Request-ID': 'req-abc123' } },
          )
        : eventPage(rows)
    })
    const user = userEvent.setup()
    open()
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('req-abc123')
    await user.click(within(alert).getByRole('button', { name: /try again|retry/i }))
    await table()
    expect(calls).toBe(2)
  })

  it('does not leak a 403 body and offers no data', async () => {
    serveEvents(() =>
      HttpResponse.json(
        { type: 'about:blank', title: 'Forbidden', status: 403, detail: 'internal: role table x' },
        { status: 403 },
      ),
    )
    open()
    expect(await screen.findByRole('alert')).toBeVisible()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })

  it('treats a response that breaks the contract as an error, not a crash', async () => {
    serveEvents(() => eventPage([{ ...rows[0], severity: 'urgent' } as never]))
    open()
    expect(await screen.findByRole('alert')).toBeVisible()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })
})

describe('EventsPage: filters and the URL', () => {
  it('sends every filter to the API and writes it to the URL', async () => {
    const seen = serveEvents(() => eventPage(rows))
    const user = userEvent.setup()
    const { router } = open()
    await table()
    await user.selectOptions(screen.getByLabelText('Time range'), '24h')
    await user.type(screen.getByLabelText('Application'), 'nginx')
    await user.type(screen.getByLabelText('Source IP'), '203.0.113.10')
    await user.type(screen.getByLabelText('Method'), 'get')
    await user.type(screen.getByLabelText('Status code'), '404')
    await user.type(screen.getByLabelText('Path'), '/admin')
    await user.type(screen.getByLabelText('Host'), 'Shop.Test')
    await user.type(screen.getByLabelText('Username'), 'alice')
    await user.click(screen.getByRole('button', { name: 'Apply filters' }))
    await waitFor(() => {
      expect(seen.at(-1)?.get('status_code')).toBe('404')
    })
    const last = seen.at(-1)
    expect(last?.get('source_app')).toBe('nginx')
    expect(last?.get('source_ip')).toBe('203.0.113.10')
    expect(last?.get('method')).toBe('GET')
    expect(last?.get('path')).toBe('/admin')
    expect(last?.get('username')).toBe('alice')
    expect(last?.get('host')).toBe('shop.test')
    expect(last?.has('from')).toBe(true)
    expect(last?.has('status_class')).toBe(false)
    const search = new URLSearchParams(router.state.location.search)
    expect(Object.fromEntries(search)).toEqual({
      range: '24h',
      source_app: 'nginx',
      source_ip: '203.0.113.10',
      method: 'GET',
      status: '404',
      path: '/admin',
      host: 'shop.test',
      username: 'alice',
    })
  })

  it('filters by status class and path prefix, applied as soon as a select changes', async () => {
    const seen = serveEvents(() => eventPage(rows))
    const user = userEvent.setup()
    open()
    await table()
    await user.type(screen.getByLabelText('Path prefix'), '/wp-')
    await user.selectOptions(screen.getByLabelText('Status class'), '4')
    await waitFor(() => {
      expect(seen.at(-1)?.get('status_class')).toBe('4')
    })
    expect(seen.at(-1)?.get('path_prefix')).toBe('/wp-') // typed text rides along with the select
    expect(seen.at(-1)?.has('status_code')).toBe(false)
  })

  it('lets a status code take precedence over a class, as the API requires', async () => {
    const seen = serveEvents(() => eventPage(rows))
    const user = userEvent.setup()
    open()
    await table()
    await user.type(screen.getByLabelText('Status code'), '403')
    await user.selectOptions(screen.getByLabelText('Status class'), '4')
    await waitFor(() => {
      expect(seen.at(-1)?.get('status_code')).toBe('403')
    })
    expect(seen.at(-1)?.has('status_class')).toBe(false)
  })

  it('applies the last 24 hours, and says so, when a filter needs a window', async () => {
    const seen = serveEvents(() => eventPage(rows))
    const user = userEvent.setup()
    open()
    await table()
    await user.type(screen.getByLabelText('Status code'), '404')
    await user.click(screen.getByRole('button', { name: 'Apply filters' }))
    expect(await screen.findByText(/last 24 hours is shown/)).toBeVisible()
    const from = Date.parse(seen.at(-1)?.get('from') ?? '')
    expect(Math.abs(Date.now() - 86_400_000 - from)).toBeLessThan(60_000)
  })

  it('explains, and sends nothing, when the window is wider than the API allows', async () => {
    const seen = serveEvents(() => eventPage(rows))
    open('/events?status=404&from=2026-01-01T00:00&to=2026-03-01T00:00')
    expect(await screen.findByRole('alert')).toHaveTextContent('at most 7 days')
    expect(seen).toHaveLength(0)
  })

  it('opens from a shared URL: the form shows the filters and the request carries them', async () => {
    const seen = serveEvents(() => eventPage(rows))
    open('/events?range=1h&source_ip=203.0.113.10&method=POST&class=5&prefix=%2Fwp-')
    await table()
    expect(screen.getByLabelText('Source IP')).toHaveValue('203.0.113.10')
    expect(screen.getByLabelText('Method')).toHaveValue('POST')
    expect(screen.getByLabelText('Status class')).toHaveValue('5')
    expect(screen.getByLabelText('Path prefix')).toHaveValue('/wp-')
    expect(screen.getByLabelText('Time range')).toHaveValue('1h')
    expect(seen[0]?.get('method')).toBe('POST')
    expect(seen[0]?.get('status_class')).toBe('5')
    expect(seen[0]?.get('path_prefix')).toBe('/wp-')
  })

  it('shows a custom range and sends it as UTC', async () => {
    const seen = serveEvents(() => eventPage(rows))
    open('/events?from=2026-11-01T10:00&to=2026-11-01T12:30')
    await table()
    expect(screen.getByLabelText('Time range')).toHaveValue('custom')
    expect(screen.getByLabelText('From (UTC)')).toHaveValue('2026-11-01T10:00')
    expect(seen[0]?.get('from')).toBe('2026-11-01T10:00:00Z')
    expect(seen[0]?.get('to')).toBe('2026-11-01T12:30:00Z')
  })

  it('treats hand-edited or hostile URL values as no filter, never as an error page', async () => {
    const seen = serveEvents(() => eventPage(rows))
    open(
      '/events?status=abc&class=9&source_ip=1.2.3.4%27%20OR%201%3D1&method=GET%20%2F&range=forever&path=a%0Ab&from=nope&event=../../etc/passwd&x=1',
    )
    await table()
    const sent = seen[0]
    for (const key of ['status_code', 'status_class', 'source_ip', 'method', 'path', 'from']) {
      expect(sent?.has(key)).toBe(false)
    }
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument() // the bad event id opens nothing
  })

  it('tells the user when a typed value is not valid, and does not send it', async () => {
    const seen = serveEvents(() => eventPage(rows))
    const user = userEvent.setup()
    open()
    await table()
    await user.type(screen.getByLabelText('Status code'), '999')
    await user.type(screen.getByLabelText('Source IP'), 'not-an-ip')
    expect(screen.getByRole('status')).toHaveTextContent(/Source IP, Status code/)
    await user.click(screen.getByRole('button', { name: 'Apply filters' }))
    await waitFor(() => {
      expect(seen.length).toBeGreaterThan(0)
    })
    expect(seen.at(-1)?.has('status_code')).toBe(false)
    expect(seen.at(-1)?.has('source_ip')).toBe(false)
  })

  it('puts only search terms in the URL (no cursor, no token), and clears them', async () => {
    serveEvents((p) => (p.get('cursor') ? eventPage(rows) : eventPage(rows, 'CURSOR1')))
    const user = userEvent.setup()
    const { router } = open('/events?range=24h&status=404')
    await table()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await screen.findByText('Page 2')
    const search = router.state.location.search
    expect(search).not.toMatch(/cursor|token|bearer|password|CURSOR1/i)
    await user.click(screen.getByRole('button', { name: 'Clear filters' }))
    await waitFor(() => {
      expect(router.state.location.search).toBe('')
    })
  })

  it('filters by an address from the table and from the drawer', async () => {
    const seen = serveEvents(() => eventPage(rows))
    serveEventDetail(makeEventDetail({ id: eventId(1) }))
    const user = userEvent.setup()
    const { router } = open()
    const t = within(await table())
    await user.click(t.getByRole('button', { name: 'Show only events from 198.51.100.7' }))
    await waitFor(() => {
      expect(seen.at(-1)?.get('source_ip')).toBe('198.51.100.7')
    })
    expect(router.state.location.search).toContain('source_ip=198.51.100.7')
    await user.click(
      screen.getAllByRole('button', { name: /View event details/ })[0] as HTMLElement,
    )
    const dialog = await screen.findByRole('dialog')
    await user.click(
      within(dialog).getByRole('button', { name: 'Show all events from this address' }),
    )
    await waitFor(() => {
      expect(seen.at(-1)?.get('source_ip')).toBe('203.0.113.10')
    })
  })
})

describe('EventsPage: pagination', () => {
  it('follows the cursor forward and back, and starts over when a filter changes', async () => {
    const seen = serveEvents((p) => {
      const cursor = p.get('cursor')
      if (cursor === 'C2')
        return eventPage([makeEvent({ id: eventId(9), description: 'second page' })])
      if (cursor === 'C1')
        return eventPage([makeEvent({ id: eventId(5), description: 'first page B' })], 'C2')
      return eventPage([makeEvent({ id: eventId(4), description: 'first page A' })], 'C1')
    })
    const user = userEvent.setup()
    open()
    await screen.findByText('first page A')
    expect(screen.getByRole('button', { name: /Previous/ })).toBeDisabled()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await screen.findByText('first page B')
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await screen.findByText('second page')
    expect(screen.getByRole('button', { name: /Next/ })).toBeDisabled() // last page: no cursor
    expect(seen.map((p) => p.get('cursor'))).toEqual([null, 'C1', 'C2'])
    await user.click(screen.getByRole('button', { name: /Previous/ }))
    await screen.findByText('first page B')
    // A new filter is a new result set: page 1, no cursor.
    await user.selectOptions(screen.getByLabelText('Time range'), '1h')
    await screen.findByText('first page A')
    expect(seen.at(-1)?.has('cursor')).toBe(false)
    expect(screen.getByText('Page 1')).toBeVisible()
  })

  it('keeps every page on the same time window until Refresh', async () => {
    const seen = serveEvents((p) => eventPage(rows, p.get('cursor') ? null : 'C1'))
    const user = userEvent.setup()
    open('/events?range=1h')
    await table()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await screen.findByText('Page 2')
    expect(seen[1]?.get('from')).toBe(seen[0]?.get('from'))
  })

  it('hides the pager when everything fits on one page', async () => {
    serveEvents(() => eventPage(rows))
    open()
    await table()
    expect(screen.queryByRole('navigation', { name: 'Pagination' })).not.toBeInTheDocument()
  })
})

describe('EventsPage: untrusted content is text', () => {
  const evil = {
    description: '<img src=x onerror="window.__pwned=1"> <script>window.__pwned=2</script>',
    raw: '<svg onload="window.__pwned=3"> GET /<b>x</b> \u001b[31mred\u001b[0m end ‮gpj.exe',
    path: '/"><script>window.__pwned=4</script>',
  }

  it('renders markup in descriptions, actions, sources and links as literal characters', async () => {
    serveEvents(() =>
      eventPage([
        makeEvent({
          id: eventId(7),
          description: evil.description,
          action: 'a<b>c',
          source_app: '<i>app</i>',
        }),
      ]),
    )
    const { container } = open()
    const t = within(await table())
    expect(t.getByText(evil.description)).toBeVisible()
    expect(t.getByText('a<b>c')).toBeVisible()
    expect(t.getByText('<i>app</i>')).toBeVisible()
    for (const tag of ['img', 'script', 'b', 'i']) {
      expect(container.querySelector(`td ${tag}`)).toBeNull()
    }
    expect(container.querySelector('[onerror], [onload]')).toBeNull()
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined()
  })

  it('renders the raw line, every metadata key and every value as text in the drawer', async () => {
    serveEvents(() => eventPage([makeEvent({ id: eventId(7) })]))
    serveEventDetail(
      makeEventDetail({
        id: eventId(7),
        description: evil.description,
        raw: evil.raw,
        metadata: { path: evil.path, '<u>key</u>': '<u>value</u>', nested: { a: ['<b>'] } },
      }),
    )
    const user = userEvent.setup()
    open()
    await user.click(await screen.findByRole('button', { name: /View event details/ }))
    const dialog = await screen.findByRole('dialog')
    const raw = await within(dialog).findByLabelText('Raw log line')
    // Literal markup is shown; the escape and the direction override are marked, not applied.
    expect(raw).toHaveTextContent('<svg onload="window.__pwned=3"> GET /<b>x</b>')
    expect(raw.textContent).toContain('‹U+001B›[31mred‹U+001B›[0m end ‹U+202E›gpj.exe')
    expect(raw.textContent).not.toContain('‮')
    expect(raw.textContent).not.toContain('\u001b')
    expect(within(dialog).getByText('<u>key</u>')).toBeVisible()
    expect(within(dialog).getByText('<u>value</u>')).toBeVisible()
    expect(within(dialog).getByText(evil.path)).toBeVisible()
    for (const tag of ['img', 'script', 'b', 'u']) {
      expect(dialog.querySelector(tag)).toBeNull()
    }
    expect(dialog.querySelector('[onerror], [onload]')).toBeNull()
    expect(dialog.querySelector('a[href]')).toBeNull() // no link is ever built from event data
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined()
  })

  it('never builds a link from an event field, even one that looks like a URL', async () => {
    serveEvents(() =>
      eventPage([
        makeEvent({
          id: eventId(7),
          description: 'javascript:alert(1) http://evil.test/',
          source_ip: '203.0.113.10',
        }),
      ]),
    )
    open()
    const t = within(await table())
    expect(t.queryAllByRole('link')).toHaveLength(0)
  })
})

describe('EventsPage: the event drawer', () => {
  it('opens on an event, shows normalized fields and raw evidence, and closes into the URL', async () => {
    serveEvents(() => eventPage(rows))
    serveEventDetail(
      makeEventDetail({
        id: eventId(1),
        destination_ip: '10.0.0.5',
        metadata: { status_code: 404, path: '/admin' },
      }),
    )
    const user = userEvent.setup()
    const { router } = open()
    await user.click(
      (await screen.findAllByRole('button', { name: /View event details/ }))[0] as HTMLElement,
    )
    const dialog = await screen.findByRole('dialog', { name: 'Event details' })
    expect(router.state.location.search).toBe(`?event=${eventId(1)}`)
    expect(await within(dialog).findByText('10.0.0.5')).toBeVisible()
    expect(within(dialog).getByText('Failure')).toBeVisible()
    expect(within(dialog).getByText('Low')).toBeVisible()
    expect(within(dialog).getByText('status_code')).toBeVisible()
    expect(within(dialog).getByText('404')).toBeVisible()
    expect(within(dialog).getByLabelText('Raw log line')).toHaveTextContent('GET /admin HTTP/1.1')
    await user.click(within(dialog).getByRole('button', { name: 'Close event details' }))
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    })
    expect(router.state.location.search).toBe('')
  })

  it('opens straight from a shared link, keeping the filters', async () => {
    serveEvents(() => eventPage(rows))
    serveEventDetail(makeEventDetail({ id: eventId(2), description: 'shared event' }))
    open(`/events?status=404&range=24h&event=${eventId(2)}`)
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByText('shared event')).toBeVisible()
    expect(screen.getByLabelText('Status code')).toHaveValue('404')
  })

  it('says so when the event is gone (retention) and when there is no raw line', async () => {
    serveEvents(() => eventPage(rows))
    serveEventDetail(null)
    const first = open(`/events?event=${eventId(2)}`)
    expect(await screen.findByText(/no longer stored/)).toBeVisible()
    first.unmount()
    serveEventDetail(makeEventDetail({ raw: null, metadata: {} }))
    open(`/events?event=${eventId(2)}`)
    expect(await screen.findByText('No raw line was stored for this event.')).toBeVisible()
    expect(screen.getByText('This event carries no extra fields.')).toBeVisible()
  })

  it('reports a failed detail request with a retry', async () => {
    serveEvents(() => eventPage(rows))
    let calls = 0
    server.use(
      http.get('*/api/v1/events/:id', () => {
        calls += 1
        return calls === 1
          ? HttpResponse.json(
              { type: 'about:blank', title: 'Server Error', status: 500 },
              { status: 500 },
            )
          : HttpResponse.json(makeEventDetail({ description: 'recovered' }))
      }),
    )
    const user = userEvent.setup()
    open(`/events?event=${eventId(1)}`)
    const dialog = await screen.findByRole('dialog')
    await user.click(await within(dialog).findByRole('button', { name: /try again|retry/i }))
    expect(await within(dialog).findByText('recovered')).toBeVisible()
  })
})

describe('EventsPage: roles', () => {
  it.each(['viewer', 'analyst', 'admin'] as const)('%s can read events', async (role) => {
    serveEvents(() => eventPage(rows))
    open('/events', role)
    expect(await table()).toBeVisible()
    expect(screen.getByRole('search', { name: 'Filter events' })).toBeVisible()
  })

  it('lists Events in the navigation for a viewer, who gets no admin entries', async () => {
    serveEvents(() => eventPage(rows))
    open('/events', 'viewer')
    await table()
    const nav = screen.getByRole('navigation', { name: /primary|main/i })
    expect(within(nav).getByRole('link', { name: 'Events' })).toBeVisible()
    expect(within(nav).queryByRole('link', { name: 'Administration' })).not.toBeInTheDocument()
  })
})
