import { ArrowLeft } from 'lucide-react'
import { Link, useParams } from 'react-router'

import { describeError } from '../../api/errors'
import type { AlertDetail } from '../../api/schemas/workflow'
import { Badge } from '../../components/ui/Badge'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { ErrorState } from '../../components/ui/ErrorState'
import { SeverityBadge } from '../../components/ui/SeverityBadge'
import { Skeleton } from '../../components/ui/Skeleton'
import { StatusBadge } from '../../components/ui/StatusBadge'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { PageHeader } from '../../components/PageHeader'
import { formatNumber, formatUtcLongDateTime } from '../../lib/format'
import { ROUTES } from '../../routes'
import { useAuth } from '../auth/useAuth'
import { EventLink, IpEventsLink } from '../events/EventLinks'
import { HistorySection } from '../workflow/HistorySection'
import { RESOLUTION_REASON_LABEL } from '../workflow/meta'
import { AlertActions } from './AlertActions'
import { MlPanel } from './MlPanel'
import { useAlert, useAlertHistory } from './queries'

export default function AlertDetailPage() {
  const { alertId = '' } = useParams()
  return (
    <>
      <PageHeader title="Alert details" />
      <Link
        to={ROUTES.alerts.path}
        className="-mt-4 mb-section inline-flex items-center gap-1.5 text-sm text-accent-ink underline-offset-2 hover:underline"
      >
        <ArrowLeft className="size-4" aria-hidden="true" />
        All alerts
      </Link>
      <AlertView id={alertId} />
    </>
  )
}

function AlertView({ id }: { id: string }) {
  const query = useAlert(id)
  if (query.isPending) {
    return (
      <div role="status">
        <span className="sr-only">Loading alert…</span>
        <Skeleton className="h-48 w-full" />
      </div>
    )
  }
  if (query.data === undefined) {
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
  return <AlertBody alert={query.data} />
}

function AlertBody({ alert }: { alert: AlertDetail }) {
  const { canWrite } = useAuth()
  const history = useAlertHistory(alert.id)
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-section lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <div className="space-y-section">
        <Card aria-labelledby="alert-title">
          <CardHeader
            title={alert.title}
            titleId="alert-title"
            description={`${alert.rule_name} · ${alert.rule_key}`}
          />
          <CardBody className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={alert.severity} />
              <StatusBadge status={alert.status} />
              {alert.source === 'ml' ? <Badge tone="accent">ML · advisory</Badge> : null}
              {alert.incident ? (
                <Link
                  to={`${ROUTES.incidents.path}/${alert.incident.id}`}
                  className="type-data text-sm text-accent-ink underline-offset-2 hover:underline"
                >
                  {alert.incident.reference}
                </Link>
              ) : null}
            </div>
            <p className="[overflow-wrap:anywhere] text-text">{alert.description}</p>
            <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
              <Item label="First seen">
                <time dateTime={alert.first_seen}>
                  {formatUtcLongDateTime(alert.first_seen)} UTC
                </time>
              </Item>
              <Item label="Last seen">
                <time dateTime={alert.last_seen}>{formatUtcLongDateTime(alert.last_seen)} UTC</time>
              </Item>
              <Item label="Events">{formatNumber(alert.count)}</Item>
              <Item label="Assignee">{alert.assignee?.username ?? 'Unassigned'}</Item>
              <Item label="Why this severity">{alert.severity_reason}</Item>
              <Item label="Acknowledged">
                {alert.acknowledged_at
                  ? `${formatUtcLongDateTime(alert.acknowledged_at)} UTC by ${alert.acknowledged_by ?? 'unknown'}`
                  : 'Not yet'}
              </Item>
              <Item label="Source addresses">
                {alert.entities.ips.length === 0 ? (
                  '—'
                ) : (
                  <span className="type-data">
                    {alert.entities.ips.map((ip, i) => (
                      <span key={ip}>
                        {i > 0 ? ', ' : ''}
                        <IpEventsLink
                          ip={ip}
                          window={{ from: alert.first_seen, to: alert.last_seen }}
                        />
                      </span>
                    ))}
                  </span>
                )}
              </Item>
              <Item label="Users">
                <span className="type-data">{alert.entities.users.join(', ') || '—'}</span>
                {alert.entities.users.some((u) => PSEUDONYM.test(u)) ? (
                  <span className="mt-1 block text-xs text-text-muted">
                    An acct- name is a pseudonym for a customer account of the reporting
                    application, never an email address. Ask that application&rsquo;s team to
                    resolve it.
                  </span>
                ) : null}
              </Item>
            </dl>
            {alert.resolution ? (
              <div className="rounded-md bg-surface-sunken p-3 text-sm">
                <p className="font-medium text-text">
                  Closed: {RESOLUTION_REASON_LABEL[alert.resolution.reason]}
                </p>
                <p className="text-text-muted">
                  by {alert.resolution.resolved_by},{' '}
                  {formatUtcLongDateTime(alert.resolution.resolved_at)} UTC
                </p>
                {alert.resolution.note ? (
                  <p className="mt-1 whitespace-pre-wrap">{alert.resolution.note}</p>
                ) : null}
              </div>
            ) : null}
            <div>
              <p className="mb-1 type-overline text-text-subtle">MITRE ATT&amp;CK</p>
              {alert.mitre.length > 0 ? (
                <ul className="flex flex-wrap gap-1.5">
                  {alert.mitre.map((m) => (
                    <li key={`${m.technique_id}${m.subtechnique_id ?? ''}`}>
                      <Badge>
                        {m.tactic} · {m.technique}{' '}
                        <span className="type-data">{m.subtechnique_id ?? m.technique_id}</span>
                      </Badge>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-text-muted">
                  {alert.mitre_unmapped_reason ?? 'No mapping.'}
                </p>
              )}
            </div>
          </CardBody>
        </Card>

        <MlPanel alert={alert} />

        <Card aria-labelledby="evidence-title">
          <CardHeader
            title="Evidence"
            titleId="evidence-title"
            description={`${formatNumber(alert.evidence.length)} of ${formatNumber(alert.evidence_event_ids.length)} linked events are still stored`}
          />
          <CardBody>
            {alert.evidence.length === 0 ? (
              <p className="text-text-muted">
                No linked events remain. They may have expired under the retention policy.
              </p>
            ) : (
              <Table caption="Events that triggered this alert">
                <THead>
                  <Tr>
                    <Th>Time (UTC)</Th>
                    <Th>Event</Th>
                    <Th>Source</Th>
                    <Th>Application</Th>
                    <Th>Description</Th>
                  </Tr>
                </THead>
                <tbody>
                  {alert.evidence.map((e) => (
                    <Tr key={e.id}>
                      <Td className="whitespace-nowrap text-text-muted">
                        <time dateTime={e.timestamp}>{formatUtcLongDateTime(e.timestamp)}</time>
                      </Td>
                      <Td className="whitespace-nowrap">
                        {e.action} <span className="text-text-subtle">({e.outcome})</span>
                      </Td>
                      <Td mono>
                        {e.source_ip ? (
                          <IpEventsLink
                            ip={e.source_ip}
                            window={{ from: alert.first_seen, to: alert.last_seen }}
                          />
                        ) : (
                          '—'
                        )}
                      </Td>
                      <Td>{e.source_app ?? '—'}</Td>
                      <Td className="min-w-56">
                        <EventLink id={e.id}>{e.description}</EventLink>
                      </Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            )}
          </CardBody>
        </Card>
      </div>

      <div className="space-y-section">
        <Card aria-labelledby="investigate-title">
          <CardHeader title="Investigation" titleId="investigate-title" />
          <CardBody>
            {canWrite ? (
              <AlertActions alert={alert} />
            ) : (
              <p className="text-text-muted">
                You have read-only access. Ask an analyst or admin to change this alert.
              </p>
            )}
          </CardBody>
        </Card>
        <Card aria-labelledby="history-title">
          <CardHeader
            title="Notes and history"
            titleId="history-title"
            description="Newest first"
          />
          <CardBody>
            <HistorySection query={history} label="Alert history" />
          </CardBody>
        </Card>
      </div>
    </div>
  )
}

/** Account handles sent by the APORIA storefront: `acct-` plus 16 hex characters. */
const PSEUDONYM = /^acct-[0-9a-f]{16}$/

function Item({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="type-overline text-text-subtle">{label}</dt>
      <dd className="mt-0.5 [overflow-wrap:anywhere] text-text">{children}</dd>
    </div>
  )
}
