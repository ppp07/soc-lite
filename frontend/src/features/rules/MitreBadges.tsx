import type { Rule } from '../../api/schemas/rules'
import { Badge } from '../../components/ui/Badge'

/** The rule's ATT&CK mappings, or the stated reason it has none. */
export function MitreBadges({ rule, compact = false }: { rule: Rule; compact?: boolean }) {
  if (rule.mitre.length === 0) {
    return (
      <p className="text-sm text-text-muted">
        {compact ? 'Not mapped' : (rule.mitre_unmapped_reason ?? 'Not mapped to a technique.')}
      </p>
    )
  }
  return (
    <ul className="flex flex-wrap gap-1.5">
      {rule.mitre.map((m) => (
        <li key={`${m.technique_id}${m.subtechnique_id ?? ''}`}>
          <Badge>
            {compact ? null : (
              <>
                {m.tactic} · {m.technique}{' '}
              </>
            )}
            <span className="type-data">{m.subtechnique_id ?? m.technique_id}</span>
          </Badge>
        </li>
      ))}
    </ul>
  )
}
