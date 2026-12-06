import { ROUTES } from '../../routes'
import {
  EVENT_ID,
  formatUtcInput,
  isIp,
  toSearchParams,
  EMPTY_FILTERS,
  type Filters,
} from './filters'

/**
 * Links into the Events page, built only from values that pass the same checks the page applies
 * to the URL, and always through URLSearchParams (never string concatenation), so data from a log
 * or an alert cannot add parameters, break out of the query or point anywhere else.
 */
export function eventsPath(filters: Partial<Filters> = {}, eventId?: string): string {
  const params = toSearchParams({ ...EMPTY_FILTERS, ...filters })
  if (eventId && EVENT_ID.test(eventId)) params.set('event', eventId)
  const query = params.toString()
  return query ? `${ROUTES.events.path}?${query}` : ROUTES.events.path
}

/** Events from one address, or null when the value is not an IP address. */
export function eventsFromIpPath(ip: string, window?: { from: string; to: string }): string | null {
  if (!isIp(ip)) return null
  let filters: Partial<Filters> = { source_ip: ip }
  if (window) {
    const from = Date.parse(window.from)
    const to = Date.parse(window.to)
    if (!Number.isNaN(from) && !Number.isNaN(to)) {
      // Whole minutes, with a margin of five minutes either side of the alert's own span.
      filters = {
        ...filters,
        from: formatUtcInput(Math.floor((from - 300_000) / 60_000) * 60_000),
        to: formatUtcInput(Math.ceil((to + 300_000) / 60_000) * 60_000),
      }
    }
  }
  return eventsPath(filters)
}

/** One event's details (the drawer opens on arrival), or null when the id is not an event id. */
export function eventPath(id: string): string | null {
  return EVENT_ID.test(id) ? eventsPath({}, id) : null
}
