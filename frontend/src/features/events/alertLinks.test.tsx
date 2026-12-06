import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it } from 'vitest'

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
import { makeAlert, makeAlertDetail, page, resetSession } from '../../test/workflowFixtures'

afterEach(resetSession)

const ALERT = 'a'.repeat(24)
const FIRST = '2026-11-01T10:00:30Z'
const LAST = '2026-11-01T10:07:10Z'

function serveAlert(over: Parameters<typeof makeAlertDetail>[0] = {}) {
  server.use(
    http.get(`*/api/v1/alerts/${ALERT}`, () =>
      HttpResponse.json(
        makeAlertDetail({
          id: ALERT,
          first_seen: FIRST,
          last_seen: LAST,
          entities: { ips: ['203.0.113.9', '198.51.100.4'], users: ['root'] },
          evidence: [
            {
              id: eventId(0xabc),
              timestamp: FIRST,
              category: 'authentication',
              action: 'ssh_login',
              outcome: 'failure',
              severity: 'medium',
              description: 'Failed SSH login <b>root</b>',
              source_ip: '203.0.113.9',
              destination_ip: null,
              source_app: 'sshd',
            },
          ],
          ...over,
        }),
      ),
    ),
    http.get(`*/api/v1/alerts/${ALERT}/history`, () => HttpResponse.json(page([]))),
  )
}

describe('alert evidence links to the Events page', () => {
  it('links each source address and each evidence event to a pre-filtered Events view', async () => {
    serveAlert()
    renderApp(`/alerts/${ALERT}`, { signedInAs: 'viewer' })
    const evidence = await screen.findByRole('table', { name: /Events that triggered this alert/ })
    const addr = within(evidence).getByRole('link', { name: 'Show events from 203.0.113.9' })
    expect(addr).toHaveAttribute(
      'href',
      '/events?from=2026-11-01T09%3A55&to=2026-11-01T10%3A13&source_ip=203.0.113.9',
    )
    const event = within(evidence).getByRole('link', { name: 'Failed SSH login <b>root</b>' })
    expect(event).toHaveAttribute('href', `/events?event=${eventId(0xabc)}`)
    // The alert's own list of addresses links too, one link per address.
    expect(screen.getAllByRole('link', { name: 'Show events from 198.51.100.4' })).toHaveLength(1)
  })

  it('follows an address link to the filtered list, with the alert window as a custom range', async () => {
    serveAlert()
    const seen = serveEvents(() => eventPage([makeEvent()]))
    const user = userEvent.setup()
    const { router } = renderApp(`/alerts/${ALERT}`, { signedInAs: 'viewer' })
    const evidence = await screen.findByRole('table', { name: /Events that triggered this alert/ })
    await user.click(within(evidence).getByRole('link', { name: 'Show events from 203.0.113.9' }))
    await screen.findByRole('table', { name: 'Events, newest first' })
    expect(router.state.location.pathname).toBe('/events')
    expect(screen.getByLabelText('Source IP')).toHaveValue('203.0.113.9')
    expect(screen.getByLabelText('Time range')).toHaveValue('custom')
    expect(seen.at(-1)?.get('source_ip')).toBe('203.0.113.9')
    expect(seen.at(-1)?.get('from')).toBe('2026-11-01T09:55:00Z')
    expect(seen.at(-1)?.get('to')).toBe('2026-11-01T10:13:00Z')
  })

  it('follows an evidence link straight to that event in the drawer', async () => {
    serveAlert()
    serveEvents(() => eventPage([makeEvent()]))
    serveEventDetail(makeEventDetail({ id: eventId(0xabc), description: 'the linked event' }))
    const user = userEvent.setup()
    renderApp(`/alerts/${ALERT}`, { signedInAs: 'viewer' })
    const evidence = await screen.findByRole('table', { name: /Events that triggered this alert/ })
    await user.click(within(evidence).getByRole('link', { name: /Failed SSH login/ }))
    const dialog = await screen.findByRole('dialog', { name: 'Event details' })
    expect(await within(dialog).findByText('the linked event')).toBeVisible()
  })

  it('never turns something that is not an address or an event id into a link', async () => {
    serveAlert({
      entities: { ips: ['203.0.113.9&status=404', '//evil.test'], users: [] },
      evidence: [
        {
          id: 'not-an-id/../x',
          timestamp: FIRST,
          category: 'web',
          action: 'http_request',
          outcome: 'failure',
          severity: 'low',
          description: 'odd',
          source_ip: 'javascript:alert(1)',
          destination_ip: null,
          source_app: 'nginx',
        },
      ],
    })
    renderApp(`/alerts/${ALERT}`, { signedInAs: 'viewer' })
    const evidence = await screen.findByRole('table', { name: /Events that triggered this alert/ })
    expect(within(evidence).queryAllByRole('link')).toHaveLength(0)
    expect(within(evidence).getByText('odd')).toBeVisible()
    expect(within(evidence).getByText('javascript:alert(1)')).toBeVisible()
    expect(screen.queryByRole('link', { name: /Show events from/ })).not.toBeInTheDocument()
  })

  it('links the source address in the alerts list', async () => {
    server.use(
      http.get('*/api/v1/alerts', () =>
        HttpResponse.json(page([makeAlert({ id: ALERT, first_seen: FIRST, last_seen: LAST })])),
      ),
    )
    renderApp('/alerts', { signedInAs: 'viewer' })
    const table = await screen.findByRole('table', { name: /Alerts, newest first/ })
    await waitFor(() => {
      expect(
        within(table).getByRole('link', { name: 'Show events from 203.0.113.9' }),
      ).toHaveAttribute(
        'href',
        '/events?from=2026-11-01T09%3A55&to=2026-11-01T10%3A13&source_ip=203.0.113.9',
      )
    })
  })
})
