import { X } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'

import type { AuditRecord } from '../../api/schemas/audit'
import { useModalDialog } from '../../components/useModalDialog'
import { formatUtcLongDateTime } from '../../lib/format'
import { visibleText } from '../../lib/safeText'
import { OutcomeBadge } from './AuditTable'
import { detailsText } from './details'
import { actorLabel } from './labels'
import { actorLink, auditPath, ipFilterPath, targetLink } from './links'

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-0.5 sm:grid-cols-[9rem_1fr] sm:gap-3">
      <dt className="text-sm text-text-subtle">{label}</dt>
      <dd className="min-w-0 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  )
}

const linkClass = 'rounded-sm text-accent-ink underline-offset-2 hover:underline'

interface AuditDrawerProps {
  record: AuditRecord
  names: ReadonlyMap<string, string>
  onClose: () => void
}

/**
 * One record, read-only. The details were sanitised by the server and are masked again here; they
 * are shown as text with control and direction characters made visible.
 */
export function AuditDrawer({ record, names, onClose }: AuditDrawerProps) {
  const ref = useModalDialog(onClose)
  const { text, masked } = detailsText(record.details)
  const target = targetLink(record)
  const actor = actorLink(record.actor_id)
  const ip = record.ip ? ipFilterPath(record.ip) : null
  const isRead = record.action === 'audit.read'
  return (
    <dialog
      ref={ref}
      aria-labelledby="audit-drawer-title"
      className="mr-0 ml-auto h-dvh max-h-none w-full max-w-2xl overflow-hidden border-l border-border bg-surface p-0 text-text backdrop:bg-overlay"
    >
      <div className="flex h-full flex-col">
        <div className="flex items-center justify-between gap-3 border-b border-border px-card py-3">
          <h2 id="audit-drawer-title" className="text-lg">
            Audit record
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close audit record"
            className="grid size-10 place-items-center rounded-md text-text-muted hover:bg-surface-sunken hover:text-text"
          >
            <X className="size-5" aria-hidden="true" />
          </button>
        </div>
        <div className="flex-1 space-y-6 overflow-y-auto overscroll-contain px-card py-4">
          <p className="rounded-md bg-surface-sunken p-3 text-sm text-text-muted">
            Read-only. Audit records are append-only: they cannot be edited or deleted from here or
            through the API.
          </p>
          <dl className="space-y-3">
            <Row label="Time">
              <time dateTime={record.ts}>{formatUtcLongDateTime(record.ts)} UTC</time>
            </Row>
            <Row label="Actor">
              {visibleText(actorLabel(record, names))}
              {record.actor_role ? ` (${visibleText(record.actor_role)})` : ''}
              <div className="type-data text-text-subtle">{visibleText(record.actor_id)}</div>
              <div className="flex flex-wrap gap-x-4">
                {record.actor_id !== 'system' ? (
                  <Link className={linkClass} to={auditPath({ actor_id: record.actor_id })}>
                    Show all records by this actor
                  </Link>
                ) : null}
                {actor ? (
                  <Link className={linkClass} to={actor}>
                    Open the actor in Administration
                  </Link>
                ) : null}
              </div>
            </Row>
            <Row label="Action">
              <span className="type-data">{visibleText(record.action)}</span>{' '}
              <Link className={linkClass} to={auditPath({ action: record.action })}>
                Show all with this action
              </Link>
            </Row>
            <Row label="Outcome">
              <OutcomeBadge outcome={record.outcome} />
            </Row>
            <Row label="Target">
              {record.target_type ? (
                <>
                  {visibleText(record.target_type)}
                  {record.target_id ? (
                    <span className="type-data"> {visibleText(record.target_id)}</span>
                  ) : null}
                  <div className="flex flex-wrap gap-x-4">
                    {target ? (
                      <Link className={linkClass} to={target.to}>
                        {target.label}
                      </Link>
                    ) : null}
                    {record.target_id ? (
                      <Link
                        className={linkClass}
                        to={auditPath({
                          target_type: record.target_type,
                          target_id: record.target_id,
                        })}
                      >
                        Show all records for this target
                      </Link>
                    ) : null}
                  </div>
                </>
              ) : (
                <span className="text-text-subtle">None</span>
              )}
            </Row>
            <Row label="IP address">
              {record.ip ? (
                <>
                  <span className="type-data">{visibleText(record.ip)}</span>{' '}
                  {ip ? (
                    <Link className={linkClass} to={ip}>
                      Show all records from this address
                    </Link>
                  ) : null}
                </>
              ) : (
                <span className="text-text-subtle">None</span>
              )}
            </Row>
            <Row label="Request ID">
              {record.request_id ? (
                <>
                  <span className="type-data">{visibleText(record.request_id)}</span>{' '}
                  <Link className={linkClass} to={auditPath({ request_id: record.request_id })}>
                    Show records from this request
                  </Link>
                </>
              ) : (
                <span className="text-text-subtle">None</span>
              )}
            </Row>
          </dl>

          {isRead ? (
            <p role="note" className="rounded-md bg-surface-sunken p-3 text-sm text-text-muted">
              This record was written when an administrator started a search of the audit log. It
              lists the filters used and how many records came back, never the records. Paging
              through the same search is not recorded, and writing this record is not itself a read,
              so audit activity does not feed on itself.
            </p>
          ) : null}

          <section aria-labelledby="audit-details-title">
            <h3 id="audit-details-title" className="mb-1 text-base">
              Details
            </h3>
            <p className="mb-2 text-sm text-text-muted">
              Sanitised by the server. Values that look like secrets are never shown.
              {masked > 0
                ? ` ${masked} value${masked === 1 ? ' was' : 's were'} hidden in this view.`
                : ''}
            </p>
            <pre className="max-h-96 overflow-auto rounded-md bg-surface-sunken p-3 type-data [overflow-wrap:anywhere] whitespace-pre-wrap">
              {text}
            </pre>
          </section>
        </div>
      </div>
    </dialog>
  )
}
