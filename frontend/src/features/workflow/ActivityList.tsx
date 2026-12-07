import type { Activity } from '../../api/schemas/workflow'
import { STATUS_LABEL, type Status } from '../../components/ui/status'
import { formatUtcLongDateTime } from '../../lib/format'

const str = (v: unknown): string => (typeof v === 'string' ? v : '')
const num = (v: unknown): string => (typeof v === 'number' ? String(v) : '0')
const statusLabel = (v: unknown): string => STATUS_LABEL[str(v) as Status] ?? str(v)

/** One plain sentence per event. Server-provided strings are rendered as text, never as HTML. */
function describeActivity(a: Activity): string {
  const d = a.data
  switch (a.kind) {
    case 'note':
      return 'added a note'
    case 'acknowledged':
      return 'acknowledged this alert'
    case 'assigned':
      return `assigned this to ${str(d['assignee'])}`
    case 'unassigned':
      return 'removed the assignee'
    case 'status_changed': {
      const base = `changed status from ${statusLabel(d['from'])} to ${statusLabel(d['to'])}`
      return d['resolution'] ? `${base} (${str(d['resolution']).replaceAll('_', ' ')})` : base
    }
    case 'reopened':
      return `reopened this (was ${statusLabel(d['from'])})`
    case 'created':
      return `created this incident from ${num(d['alerts'])} alert(s)`
    case 'updated':
      return `edited ${Object.keys((d['changes'] as Record<string, unknown> | undefined) ?? {}).join(', ') || 'details'}`
    case 'alert_linked':
      return `linked ${Array.isArray(d['alert_ids']) ? d['alert_ids'].length : 'an'} alert(s)`
    case 'alert_unlinked':
      return 'unlinked an alert'
    case 'incident_linked':
      return `linked this alert to ${str(d['incident'])}`
    case 'incident_unlinked':
      return `unlinked this alert from ${str(d['incident'])}`
    case 'response_requested':
      return `requested simulated response ${str(d['reference'])}`
    case 'response_approved':
      return `approved simulated response ${str(d['reference'])}`
    case 'response_rejected':
      return `rejected simulated response ${str(d['reference'])}`
    case 'response_cancelled':
      return `cancelled simulated response ${str(d['reference'])}`
    case 'response_finished':
      return `finished simulated response ${str(d['reference'])} (${str(d['status']).replaceAll('_', ' ')})`
  }
}

export function ActivityList({ items, label }: { items: readonly Activity[]; label: string }) {
  if (items.length === 0) {
    return <p className="text-text-muted">Nothing recorded yet.</p>
  }
  return (
    <ol aria-label={label} className="space-y-4">
      {items.map((a) => (
        <li key={a.id} className="border-l-2 border-border pl-4">
          <p className="text-sm text-text">
            <span className="font-medium">{a.actor_username}</span> {describeActivity(a)}
          </p>
          <p className="text-xs text-text-subtle">
            <time dateTime={a.ts}>{formatUtcLongDateTime(a.ts)} UTC</time>
          </p>
          {a.text ? (
            <p className="mt-1.5 rounded-md bg-surface-sunken p-3 text-sm whitespace-pre-wrap text-text">
              {a.text}
            </p>
          ) : null}
        </li>
      ))}
    </ol>
  )
}
