import type { AuditRecord } from '../../api/schemas/audit'
import { isIp } from '../events/filters'
import { EMPTY_FILTERS, OBJECT_ID, toSearchParams, type Filters } from './filters'

/** A link to the Audit page with some filters. Only validated values are ever written to a URL. */
export function auditPath(over: Partial<Filters>): string {
  const filters: Filters = { ...EMPTY_FILTERS, ...over }
  const query = toSearchParams(filters).toString()
  return query === '' ? '/audit' : `/audit?${query}`
}

const RULE_KEY = /^[a-z0-9_.]{1,64}$/

export interface TargetLink {
  to: string
  label: string
}

/**
 * Where a record's target can be opened, for the targets that have somewhere to go. A target id
 * comes from the stored record, so it is checked against the shape of that kind of id before it is
 * placed in a path or query; anything else gets no link (never an error and never a guess).
 */
export function targetLink(
  record: Pick<AuditRecord, 'target_type' | 'target_id'>,
): TargetLink | null {
  const id = record.target_id ?? ''
  switch (record.target_type) {
    case 'user':
      return OBJECT_ID.test(id)
        ? { to: `/admin?user=${id}`, label: 'Open this user in Administration' }
        : null
    case 'detection_rule':
      return RULE_KEY.test(id) ? { to: `/rules?rule=${id}`, label: 'Open this rule' } : null
    case 'source':
      return OBJECT_ID.test(id) ? { to: `/sources?source=${id}`, label: 'Open this source' } : null
    case 'api_key':
      return OBJECT_ID.test(id)
        ? { to: `/admin?key=${id}`, label: 'Find this API key in Administration' }
        : null
    case 'alert':
      return OBJECT_ID.test(id) ? { to: `/alerts/${id}`, label: 'Open this alert' } : null
    case 'incident':
      return OBJECT_ID.test(id) ? { to: `/incidents/${id}`, label: 'Open this incident' } : null
    default:
      return null
  }
}

/** The actor as a link to Administration, when it is a user (the system actor has no page). */
export function actorLink(actorId: string): string | null {
  return OBJECT_ID.test(actorId) ? `/admin?user=${actorId}` : null
}

export const ipFilterPath = (ip: string): string | null => (isIp(ip) ? auditPath({ ip }) : null)
