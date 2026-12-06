import { Link } from 'react-router'

import { visibleText } from '../../lib/safeText'
import { eventPath, eventsFromIpPath } from './links'

const linkClass = 'text-accent-ink underline-offset-2 hover:underline'

/**
 * An address that opens the Events page filtered to it (with the alert's own time span, when given).
 * Anything that is not a valid IP address is shown as plain text and never becomes a link.
 */
export function IpEventsLink({
  ip,
  window,
}: {
  ip: string
  window?: { from: string; to: string } | undefined
}) {
  const to = eventsFromIpPath(ip, window)
  if (to === null) return <>{visibleText(ip)}</>
  return (
    <Link to={to} className={linkClass} aria-label={`Show events from ${ip}`}>
      {ip}
    </Link>
  )
}

/** Text that opens one event's details in the Events page; plain text when the id is not an event id. */
export function EventLink({ id, children }: { id: string; children: string }) {
  const to = eventPath(id)
  const text = visibleText(children)
  if (to === null) return <>{text}</>
  return (
    <Link to={to} className={linkClass}>
      {text}
    </Link>
  )
}
