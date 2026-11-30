import type { AlertResolutionReason, Priority, ResolutionType } from '../../api/schemas/workflow'
import type { AlertStatus, IncidentStatus } from '../../components/ui/status'

export const ALERT_STATUS_OPTIONS: readonly AlertStatus[] = [
  'new',
  'acknowledged',
  'in_progress',
  'resolved',
  'false_positive',
]
export const INCIDENT_STATUS_OPTIONS: readonly IncidentStatus[] = [
  'open',
  'investigating',
  'contained',
  'resolved',
  'closed',
]
export const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'info'] as const

/** Mirrors the server's transition tables so the UI only offers valid moves. The API is the authority. */
export const ALERT_NEXT: Readonly<Record<AlertStatus, readonly AlertStatus[]>> = {
  new: ['acknowledged', 'in_progress', 'resolved', 'false_positive'],
  acknowledged: ['in_progress', 'resolved', 'false_positive'],
  in_progress: ['resolved', 'false_positive'],
  resolved: [],
  false_positive: [],
}
export const INCIDENT_NEXT: Readonly<Record<IncidentStatus, readonly IncidentStatus[]>> = {
  open: ['investigating', 'contained', 'resolved'],
  investigating: ['contained', 'resolved'],
  contained: ['investigating', 'resolved'],
  resolved: ['closed', 'investigating'],
  closed: ['investigating'],
}

export const RESOLUTION_REASON_LABEL: Readonly<Record<AlertResolutionReason, string>> = {
  remediated: 'Remediated',
  benign_activity: 'Benign activity',
  duplicate: 'Duplicate',
  accepted_risk: 'Accepted risk',
  rule_tuning_needed: 'Rule needs tuning',
  test_activity: 'Test activity',
  other: 'Other (note required)',
}
export const RESOLUTION_TYPE_LABEL: Readonly<Record<ResolutionType, string>> = {
  remediated: 'Remediated',
  false_alarm: 'False alarm',
  benign: 'Benign',
  risk_accepted: 'Risk accepted',
  other: 'Other',
}
export const PRIORITY_LABEL: Readonly<Record<Priority, string>> = {
  p1: 'P1 · Urgent',
  p2: 'P2 · High',
  p3: 'P3 · Normal',
  p4: 'P4 · Low',
}
export const PRIORITIES: readonly Priority[] = ['p1', 'p2', 'p3', 'p4']

export const PAGE_SIZE = 20
