import type { Source } from '../../api/schemas/sources'
import { Badge } from '../../components/ui/Badge'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { formatNumber, formatUtcDateTime } from '../../lib/format'
import { visibleText } from '../../lib/safeText'

export function StatusBadge({ status }: { status: Source['status'] }) {
  return (
    <Badge tone={status === 'active' ? 'ok' : 'neutral'}>
      {status === 'active' ? 'Active' : 'Disabled'}
    </Badge>
  )
}

export function AllowedApps({ apps }: { apps: readonly string[] }) {
  if (apps.length === 0) {
    return <span className="text-text-muted">Any application</span>
  }
  return (
    <ul className="flex flex-wrap gap-1.5" aria-label="Allowed applications">
      {apps.map((a) => (
        <li key={a}>
          <Badge tone={a === 'nginx' ? 'accent' : 'neutral'}>
            <span className="type-data">{visibleText(a)}</span>
          </Badge>
        </li>
      ))}
    </ul>
  )
}

interface SourcesTableProps {
  items: readonly Source[]
  onOpen: (id: string) => void
}

export function SourcesTable({ items, onOpen }: SourcesTableProps) {
  return (
    <Table caption="Registered log sources">
      <THead>
        <Tr>
          <Th>Source</Th>
          <Th>Status</Th>
          <Th>Allowed applications</Th>
          <Th>Last seen (UTC)</Th>
          <Th>Accepted</Th>
          <Th>Rejected</Th>
          <Th>Failed</Th>
          <Th>Keys</Th>
          <Th>Last error</Th>
        </Tr>
      </THead>
      <tbody>
        {items.map((s) => (
          <Tr key={s.id}>
            <Td className="min-w-48">
              <button
                type="button"
                onClick={() => {
                  onOpen(s.id)
                }}
                aria-label={`View and manage source: ${s.name}`}
                className="rounded-sm text-left font-medium [overflow-wrap:anywhere] text-accent-ink underline-offset-2 hover:underline"
              >
                {visibleText(s.name)}
              </button>
              <div className="type-data text-text-subtle">{s.kind}</div>
            </Td>
            <Td>
              <StatusBadge status={s.status} />
            </Td>
            <Td className="min-w-40">
              <AllowedApps apps={s.allowed_apps} />
            </Td>
            <Td className="whitespace-nowrap">
              {s.last_seen_at ? (
                <time dateTime={s.last_seen_at}>{formatUtcDateTime(s.last_seen_at)}</time>
              ) : (
                <span className="text-text-subtle">Never</span>
              )}
            </Td>
            <Td mono>{formatNumber(s.stats.accepted)}</Td>
            <Td mono>{formatNumber(s.stats.rejected)}</Td>
            <Td mono>{formatNumber(s.stats.failed)}</Td>
            <Td mono>{formatNumber(s.active_keys)}</Td>
            <Td>
              {s.last_error ? (
                <span className="type-data">{visibleText(s.last_error)}</span>
              ) : (
                <span className="text-text-subtle">None</span>
              )}
            </Td>
          </Tr>
        ))}
      </tbody>
    </Table>
  )
}
