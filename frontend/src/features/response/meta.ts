import type { BadgeTone } from '../../components/ui/Badge'
import type { ActionType, ExecutionStatus, StepStatus } from '../../api/schemas/response'

export const ACTION_LABEL: Readonly<Record<ActionType, string>> = {
  block_ip: 'Block suspicious IP',
  disable_account: 'Disable compromised account',
  isolate_endpoint: 'Isolate endpoint',
  collect_evidence: 'Collect evidence summary',
  notify_analyst: 'Notify analysts',
}

export const EXECUTION_STATUS_META: Readonly<
  Record<ExecutionStatus, { label: string; tone: BadgeTone }>
> = {
  pending_approval: { label: 'Pending approval', tone: 'coral' },
  approved: { label: 'Approved', tone: 'accent' },
  rejected: { label: 'Rejected', tone: 'neutral' },
  running: { label: 'Running', tone: 'accent' },
  completed: { label: 'Completed', tone: 'ok' },
  partially_completed: { label: 'Partially completed', tone: 'coral' },
  failed: { label: 'Failed', tone: 'coral' },
  cancelled: { label: 'Cancelled', tone: 'neutral' },
}

export const STEP_STATUS_META: Readonly<Record<StepStatus, { label: string; tone: BadgeTone }>> = {
  pending: { label: 'Pending', tone: 'neutral' },
  running: { label: 'Running', tone: 'accent' },
  completed: { label: 'Completed', tone: 'ok' },
  failed: { label: 'Failed', tone: 'coral' },
  skipped: { label: 'Skipped', tone: 'neutral' },
  cancelled: { label: 'Cancelled', tone: 'neutral' },
}

export const EXECUTION_STATUSES = Object.keys(EXECUTION_STATUS_META) as ExecutionStatus[]
export const IMPACTFUL: ReadonlySet<ActionType> = new Set([
  'block_ip',
  'disable_account',
  'isolate_endpoint',
])

const REASONS: Readonly<Record<string, string>> = {
  cancelled: 'Cancelled before this step ran',
  rejected: 'The request was rejected',
  incident_state_changed: 'The incident was closed or resolved while this ran',
  run_interrupted: 'The run was interrupted',
}

/** Plain-language form of the engine's machine-readable skip reasons. Unknown text is shown as is. */
export function describeReason(reason: string | null | undefined): string | null {
  if (!reason) return null
  const known = REASONS[reason]
  if (known) return known
  const [kind, value] = reason.split(':')
  if (kind === 'dependency_not_met') return `Skipped because step “${value ?? ''}” did not complete`
  if (kind === 'condition_not_met') {
    const what: Record<string, string> = {
      has_ips: 'the incident has no source IPs',
      has_users: 'the incident has no accounts',
    }
    const text = what[value ?? ''] ?? `condition ${value ?? ''} was not met`
    return `Skipped because ${text.replace('severity_below_', 'severity is below ')}`
  }
  return reason
}
