import { X } from 'lucide-react'
import { useEffect, useRef, type ReactNode } from 'react'

import { describeError, isApiError } from '../../api/errors'
import type { EventDetail } from '../../api/schemas/events'
import { Button } from '../../components/ui/Button'
import { ErrorState } from '../../components/ui/ErrorState'
import { Skeleton } from '../../components/ui/Skeleton'
import { SeverityBadge } from '../../components/ui/SeverityBadge'
import { formatUtcLongDateTime } from '../../lib/format'
import { visibleText } from '../../lib/safeText'
import { OutcomeBadge } from './OutcomeBadge'
import { useEvent } from './queries'

interface EventDrawerProps {
  id: string
  onClose: () => void
  onFilterIp: (ip: string) => void
}

/**
 * Details of one event, on the native <dialog> (modal: focus trap, inert page, Escape, as in the
 * navigation drawer). Read-only. Everything shown, `raw` included, is attacker-controlled text:
 * it is rendered as text nodes only (never markup, never a link target), with control and
 * direction-override characters made visible.
 */
export function EventDrawer({ id, onClose, onFilterIp }: EventDrawerProps) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const query = useEvent(id)

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    const opener = document.activeElement
    if (!dialog.open) dialog.showModal()
    return () => {
      if (dialog.open) dialog.close()
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus()
    }
  }, [])

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    const onClick = (event: MouseEvent) => {
      if (event.target === dialog) onClose() // the backdrop is the dialog element itself
    }
    dialog.addEventListener('click', onClick)
    return () => {
      dialog.removeEventListener('click', onClick)
    }
  }, [onClose])

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="event-drawer-title"
      onClose={onClose}
      className="mr-0 ml-auto h-dvh max-h-none w-full max-w-2xl overflow-hidden border-l border-border bg-surface p-0 text-text backdrop:bg-overlay"
    >
      <div className="flex h-full flex-col">
        <div className="flex items-center justify-between gap-3 border-b border-border px-card py-3">
          <h2 id="event-drawer-title" className="text-lg">
            Event details
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close event details"
            className="grid size-10 place-items-center rounded-md text-text-muted hover:bg-surface-sunken hover:text-text"
          >
            <X className="size-5" aria-hidden="true" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto overscroll-contain px-card py-4">
          <Body query={query} onFilterIp={onFilterIp} />
        </div>
      </div>
    </dialog>
  )
}

function Body({
  query,
  onFilterIp,
}: {
  query: ReturnType<typeof useEvent>
  onFilterIp: (ip: string) => void
}) {
  if (query.isPending) {
    return (
      <div role="status">
        <span className="sr-only">Loading event…</span>
        <div aria-hidden="true" className="space-y-3">
          {Array.from({ length: 6 }, (_, i) => (
            <Skeleton key={i} className="h-8 w-full" />
          ))}
        </div>
      </div>
    )
  }
  if (query.data === undefined) {
    if (isApiError(query.error) && query.error.status === 404) {
      return (
        <p className="rounded-md bg-surface-sunken p-4 text-text-muted">
          This event is no longer stored. Events are removed when they pass the retention period.
        </p>
      )
    }
    const info = describeError(query.error)
    return (
      <ErrorState
        title={info.title}
        message={info.message}
        requestId={info.requestId}
        retrying={query.isFetching}
        onRetry={() => {
          void query.refetch()
        }}
      />
    )
  }
  return <Details event={query.data} onFilterIp={onFilterIp} />
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-0.5 sm:grid-cols-[9rem_1fr] sm:gap-3">
      <dt className="text-sm text-text-subtle">{label}</dt>
      <dd className="min-w-0 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  )
}

/** A metadata value as text: strings as they are, everything else as JSON. */
function metadataText(value: unknown): string {
  if (typeof value === 'string') return visibleText(value)
  return visibleText(JSON.stringify(value, null, 2) ?? String(value), { multiline: true })
}

function Details({ event, onFilterIp }: { event: EventDetail; onFilterIp: (ip: string) => void }) {
  const entries = Object.entries(event.metadata).sort(([a], [b]) => a.localeCompare(b))
  return (
    <div className="space-y-6">
      <dl className="space-y-3">
        <Row label="Time">
          <time dateTime={event.timestamp}>{formatUtcLongDateTime(event.timestamp)} UTC</time>
        </Row>
        <Row label="Received">
          <time dateTime={event.ingested_at}>{formatUtcLongDateTime(event.ingested_at)} UTC</time>
        </Row>
        <Row label="Severity">
          <SeverityBadge severity={event.severity} />
        </Row>
        <Row label="Outcome">
          <OutcomeBadge outcome={event.outcome} />
        </Row>
        <Row label="Category">{event.category}</Row>
        <Row label="Action">
          <span className="type-data">{visibleText(event.action)}</span>
        </Row>
        <Row label="Application">{visibleText(event.source_app)}</Row>
        <Row label="Source address">
          <span className="type-data">{event.source_ip}</span>{' '}
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              onFilterIp(event.source_ip)
            }}
          >
            Show all events from this address
          </Button>
        </Row>
        <Row label="Destination">
          <span className="type-data">{event.destination_ip ?? '—'}</span>
        </Row>
        <Row label="Description">{visibleText(event.description)}</Row>
      </dl>

      <section aria-labelledby="event-metadata-title">
        <h3 id="event-metadata-title" className="mb-2 text-base">
          Fields
        </h3>
        {entries.length === 0 ? (
          <p className="text-text-muted">This event carries no extra fields.</p>
        ) : (
          <dl className="space-y-2 rounded-md bg-surface-sunken p-3 text-sm">
            {entries.map(([key, value]) => (
              <Row key={key} label={visibleText(key)}>
                <span className="type-data whitespace-pre-wrap">{metadataText(value)}</span>
              </Row>
            ))}
          </dl>
        )}
      </section>

      <section aria-labelledby="event-raw-title">
        <h3 id="event-raw-title" className="mb-1 text-base">
          Raw evidence
        </h3>
        <p className="mb-2 text-sm text-text-subtle">
          The original log line, shown as text. Control and direction-override characters are
          marked, not hidden.
        </p>
        {event.raw === null || event.raw === '' ? (
          <p className="text-text-muted">No raw line was stored for this event.</p>
        ) : (
          <pre
            // Scrollable region: must be reachable from the keyboard.
            // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
            tabIndex={0}
            aria-label="Raw log line"
            className="max-h-80 overflow-auto rounded-md border border-border bg-surface-sunken p-3 type-data text-sm [overflow-wrap:anywhere] whitespace-pre-wrap"
          >
            {visibleText(event.raw, { multiline: true })}
          </pre>
        )}
      </section>
    </div>
  )
}
