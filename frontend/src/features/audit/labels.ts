import type { AuditRecord } from '../../api/schemas/audit'

/** `names` maps user ids to usernames where known; an unknown id is shown as the id. */
export function actorLabel(
  record: Pick<AuditRecord, 'actor_id'>,
  names: ReadonlyMap<string, string>,
): string {
  if (record.actor_id === 'system') return 'system'
  return names.get(record.actor_id) ?? `${record.actor_id.slice(0, 8)}…`
}
