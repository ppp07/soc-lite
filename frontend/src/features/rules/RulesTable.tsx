import type { Rule } from '../../api/schemas/rules'
import { Badge } from '../../components/ui/Badge'
import { SeverityBadge } from '../../components/ui/SeverityBadge'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { formatSeconds } from '../../lib/format'
import { MitreBadges } from './MitreBadges'
import { isProvisional, PROVISIONAL_SUMMARY } from './provisional'
import { severitiesOf } from './summary'

interface RulesTableProps {
  items: readonly Rule[]
  onOpen: (key: string) => void
}

export function RulesTable({ items, onOpen }: RulesTableProps) {
  return (
    <Table caption="Detection rules">
      <THead>
        <Tr>
          <Th>Rule</Th>
          <Th>State</Th>
          <Th>Severity</Th>
          <Th>Looks back</Th>
          <Th>MITRE ATT&amp;CK</Th>
        </Tr>
      </THead>
      <tbody>
        {items.map((rule) => {
          const severities = severitiesOf(rule)
          const low = severities[0]
          const high = severities.at(-1)
          return (
            <Tr key={rule.key}>
              <Td className="min-w-56">
                <button
                  type="button"
                  onClick={() => {
                    onOpen(rule.key)
                  }}
                  aria-label={`View and manage rule: ${rule.name}`}
                  className="rounded-sm text-left font-medium text-accent-ink underline-offset-2 hover:underline"
                >
                  {rule.name}
                </button>
                <div className="type-data text-text-subtle">{rule.key}</div>
                {isProvisional(rule) ? (
                  <Badge tone="coral" className="mt-1">
                    {PROVISIONAL_SUMMARY}
                  </Badge>
                ) : null}
              </Td>
              <Td>
                <Badge tone={rule.enabled ? 'ok' : 'neutral'}>
                  {rule.enabled ? 'Enabled' : 'Disabled'}
                </Badge>
              </Td>
              <Td className="whitespace-nowrap">
                {low === undefined || high === undefined ? (
                  <span className="text-text-subtle">—</span>
                ) : low === high ? (
                  <SeverityBadge severity={low} />
                ) : (
                  <span className="inline-flex items-center gap-1.5">
                    <SeverityBadge severity={low} />
                    <span aria-label="up to" className="text-text-subtle">
                      –
                    </span>
                    <SeverityBadge severity={high} />
                  </span>
                )}
              </Td>
              <Td className="whitespace-nowrap">{formatSeconds(rule.lookback_seconds)}</Td>
              <Td className="min-w-48">
                <MitreBadges rule={rule} compact />
              </Td>
            </Tr>
          )
        })}
      </tbody>
    </Table>
  )
}
