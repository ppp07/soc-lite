import { Link } from 'react-router'

import type { AlertCorrelation, IncidentDetail } from '../../api/schemas/workflow'
import { Badge } from '../../components/ui/Badge'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { visibleText } from '../../lib/safeText'
import { ROUTES } from '../../routes'
import { IpEventsLink } from '../events/EventLinks'

const ROLE_TEXT: Record<string, string> = {
  seed: 'Earliest alert of the group',
  related: 'Related to an earlier alert',
  supporting: 'Supporting (lower severity or a broad rule)',
  attached: 'Joined this incident later',
  manual: 'Linked by an analyst',
}

const SIGNAL_TEXT = { source_ip: 'source IP', account: 'account' } as const

function gapText(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return ''
  if (seconds === 0) return 'overlapping in time'
  return seconds < 120 ? `${seconds} s apart` : `${Math.round(seconds / 60)} min apart`
}

function ReasonText({
  c,
  titles,
  reference,
}: {
  c: AlertCorrelation
  titles: Map<string, string>
  reference: string
}) {
  if (c.method === 'manual') return <>Linked by an analyst; no automatic reason applies.</>
  if (c.role === 'seed') return <>The earliest alert in this group.</>
  const matched = c.matched
    ? c.matched === reference
      ? 'this incident'
      : `“${visibleText(titles.get(c.matched) ?? c.matched)}”`
    : 'another alert'
  const shared = c.signals
    .map((s) => `${SIGNAL_TEXT[s.type]} ${visibleText(s.value)}`)
    .join(' and ')
  const gap = gapText(c.gap_seconds)
  return (
    <>
      Shares {shared || 'an entity'} with {matched}
      {gap ? `, ${gap}` : ''}.
    </>
  )
}

/**
 * Why SOC-Lite grouped these alerts: the entity they share and how close in time they are. Shown
 * for every incident that has automatic links; nothing here is a verdict, only the reasoning.
 */
export function CorrelationCard({ incident }: { incident: IncidentDetail }) {
  const auto = incident.correlation.filter((c) => c.method === 'auto')
  if (incident.origin !== 'auto' && auto.length === 0) return null
  const byAlert = new Map(incident.correlation.map((c) => [c.alert_id, c]))
  const titles = new Map(incident.alerts.map((a) => [a.id, a.title]))
  return (
    <Card aria-labelledby="why-title">
      <CardHeader
        title="Why these alerts are grouped"
        titleId="why-title"
        description="Alerts are grouped only when they share a source IP or account and occur close together. Review before acting; this is not a verdict."
      />
      <CardBody className="space-y-4">
        {incident.related_reference ? (
          <p className="text-sm text-text-muted">
            Follows an earlier incident for the same entities (
            {visibleText(incident.related_reference)}).
          </p>
        ) : null}
        {incident.entities.ips.length > 0 || incident.entities.users.length > 0 ? (
          <dl className="grid gap-3 text-sm sm:grid-cols-2">
            <div>
              <dt className="type-overline text-text-subtle">Source IPs</dt>
              <dd className="mt-0.5 flex flex-wrap gap-x-3 gap-y-1">
                {incident.entities.ips.length === 0
                  ? '—'
                  : incident.entities.ips.map((ip) => (
                      <IpEventsLink
                        key={ip}
                        ip={ip}
                        window={
                          incident.first_alert_at && incident.last_alert_at
                            ? { from: incident.first_alert_at, to: incident.last_alert_at }
                            : undefined
                        }
                      />
                    ))}
              </dd>
            </div>
            <div>
              <dt className="type-overline text-text-subtle">Accounts</dt>
              <dd className="mt-0.5 [overflow-wrap:anywhere]">
                {incident.entities.users.length === 0
                  ? '—'
                  : incident.entities.users.map((u) => visibleText(u)).join(', ')}
              </dd>
            </div>
          </dl>
        ) : null}
        <ol className="space-y-3">
          {incident.alerts.map((a) => {
            const c = byAlert.get(a.id)
            return (
              <li key={a.id} className="rounded-md bg-surface-sunken p-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <Link
                    to={`${ROUTES.alerts.path}/${a.id}`}
                    className="font-medium text-accent-ink underline-offset-2 hover:underline"
                  >
                    {a.title}
                  </Link>
                  {c ? <Badge>{ROLE_TEXT[c.role] ?? c.role}</Badge> : null}
                </div>
                {c ? (
                  <p className="mt-1 text-text-muted">
                    <ReasonText c={c} titles={titles} reference={incident.reference} />
                  </p>
                ) : null}
                <p className="mt-1 text-text-muted">
                  Events:{' '}
                  {a.entities.ips.length === 0
                    ? '—'
                    : a.entities.ips.slice(0, 3).map((ip, i) => (
                        <span key={ip}>
                          {i > 0 ? ', ' : ''}
                          <IpEventsLink ip={ip} window={{ from: a.first_seen, to: a.last_seen }} />
                        </span>
                      ))}
                </p>
              </li>
            )
          })}
        </ol>
      </CardBody>
    </Card>
  )
}
