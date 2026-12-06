import { Link } from 'react-router'

import type { AuditRecord } from '../../api/schemas/audit'
import { Badge } from '../../components/ui/Badge'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { formatUtcTimestamp } from '../../lib/format'
import { visibleText } from '../../lib/safeText'
import { actorLabel } from './labels'
import { auditPath } from './links'

export function OutcomeBadge({ outcome }: { outcome: string }) {
  const tone =
    outcome === 'success'
      ? 'ok'
      : outcome === 'failure' || outcome === 'denied'
        ? 'coral'
        : 'neutral'
  const label =
    { success: 'Success', failure: 'Failure', denied: 'Denied' }[outcome] ?? visibleText(outcome)
  return <Badge tone={tone}>{label}</Badge>
}

interface AuditTableProps {
  items: readonly AuditRecord[]
  names: ReadonlyMap<string, string>
  onOpen: (record: AuditRecord) => void
}

export function AuditTable({ items, names, onOpen }: AuditTableProps) {
  return (
    <Table caption="Audit records, newest first">
      <THead>
        <Tr>
          <Th>Time (UTC)</Th>
          <Th>Actor</Th>
          <Th>Action</Th>
          <Th>Outcome</Th>
          <Th>Target</Th>
          <Th>Request ID</Th>
        </Tr>
      </THead>
      <tbody>
        {items.map((r) => (
          <Tr key={r.id}>
            <Td className="whitespace-nowrap">
              <button
                type="button"
                onClick={() => {
                  onOpen(r)
                }}
                aria-label={`View audit record details, ${formatUtcTimestamp(r.ts)}, ${r.action}`}
                className="rounded-sm type-data text-accent-ink underline-offset-2 hover:underline"
              >
                <time dateTime={r.ts}>{formatUtcTimestamp(r.ts)}</time>
              </button>
            </Td>
            <Td className="whitespace-nowrap">
              {r.actor_id === 'system' ? (
                <span>system</span>
              ) : (
                <Link
                  to={auditPath({ actor_id: r.actor_id })}
                  aria-label={`Show records by ${actorLabel(r, names)}`}
                  className="rounded-sm text-accent-ink underline underline-offset-2"
                >
                  {visibleText(actorLabel(r, names))}
                </Link>
              )}
              {r.actor_role ? (
                <span className="ml-1 text-text-subtle">({visibleText(r.actor_role)})</span>
              ) : null}
            </Td>
            <Td className="type-data whitespace-nowrap">{visibleText(r.action)}</Td>
            <Td>
              <OutcomeBadge outcome={r.outcome} />
            </Td>
            <Td className="min-w-40 [overflow-wrap:anywhere]">
              {r.target_type ? (
                <>
                  <span className="text-text-subtle">{visibleText(r.target_type)}</span>
                  {r.target_id ? (
                    <span className="type-data"> {visibleText(r.target_id)}</span>
                  ) : null}
                </>
              ) : (
                <span className="text-text-subtle">—</span>
              )}
            </Td>
            <Td mono className="[overflow-wrap:anywhere]">
              {r.request_id ? (
                visibleText(r.request_id)
              ) : (
                <span className="text-text-subtle">—</span>
              )}
            </Td>
          </Tr>
        ))}
      </tbody>
    </Table>
  )
}
