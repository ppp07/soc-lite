import type { EventItem } from '../../api/schemas/events'
import { SeverityBadge } from '../../components/ui/SeverityBadge'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { formatUtcTimestamp } from '../../lib/format'
import { visibleText } from '../../lib/safeText'
import { OutcomeBadge } from './OutcomeBadge'

interface EventsTableProps {
  items: readonly EventItem[]
  onOpen: (id: string) => void
  onFilterIp: (ip: string) => void
}

/**
 * Every cell is rendered as text. The values come from monitored systems: React shows markup as
 * characters, and `visibleText` additionally makes control and direction-override characters
 * visible so a row cannot look different from what is stored.
 */
export function EventsTable({ items, onOpen, onFilterIp }: EventsTableProps) {
  return (
    <Table caption="Events, newest first">
      <THead>
        <Tr>
          <Th>Time (UTC)</Th>
          <Th>Severity</Th>
          <Th>Outcome</Th>
          <Th>Event</Th>
          <Th>Source</Th>
          <Th>Application</Th>
          <Th>Description</Th>
        </Tr>
      </THead>
      <tbody>
        {items.map((e) => (
          <Tr key={e.id}>
            <Td className="whitespace-nowrap">
              <button
                type="button"
                onClick={() => {
                  onOpen(e.id)
                }}
                aria-label={`View event details, ${formatUtcTimestamp(e.timestamp)}`}
                className="rounded-sm type-data text-accent-ink underline-offset-2 hover:underline"
              >
                <time dateTime={e.timestamp}>{formatUtcTimestamp(e.timestamp)}</time>
              </button>
            </Td>
            <Td>
              <SeverityBadge severity={e.severity} />
            </Td>
            <Td>
              <OutcomeBadge outcome={e.outcome} />
            </Td>
            <Td className="whitespace-nowrap">
              <span className="text-text-subtle">{e.category}</span>{' '}
              <span className="type-data">{visibleText(e.action)}</span>
            </Td>
            <Td mono className="whitespace-nowrap">
              <button
                type="button"
                onClick={() => {
                  onFilterIp(e.source_ip)
                }}
                aria-label={`Show only events from ${e.source_ip}`}
                className="rounded-sm text-accent-ink underline-offset-2 hover:underline"
              >
                {e.source_ip}
              </button>
            </Td>
            <Td className="whitespace-nowrap">{visibleText(e.source_app)}</Td>
            <Td className="min-w-64 [overflow-wrap:anywhere]">
              <span className="line-clamp-2">{visibleText(e.description)}</span>
            </Td>
          </Tr>
        ))}
      </tbody>
    </Table>
  )
}
