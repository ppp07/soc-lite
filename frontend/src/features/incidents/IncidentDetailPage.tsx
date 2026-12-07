import { ArrowLeft, Unlink } from 'lucide-react'
import { Link, useParams } from 'react-router'

import { describeError } from '../../api/errors'
import type { IncidentDetail } from '../../api/schemas/workflow'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { ErrorState } from '../../components/ui/ErrorState'
import { SeverityBadge } from '../../components/ui/SeverityBadge'
import { Skeleton } from '../../components/ui/Skeleton'
import { StatusBadge } from '../../components/ui/StatusBadge'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { PageHeader } from '../../components/PageHeader'
import { formatUtcDateTime, formatUtcLongDateTime } from '../../lib/format'
import { ROUTES } from '../../routes'
import { useAuth } from '../auth/useAuth'
import { HistorySection } from '../workflow/HistorySection'
import { IncidentResponseCard } from '../response/IncidentResponseCard'
import { MutationFeedback } from '../workflow/MutationFeedback'
import { PRIORITY_LABEL, RESOLUTION_TYPE_LABEL } from '../workflow/meta'
import { CorrelationCard } from './CorrelationCard'
import { IncidentActions } from './IncidentActions'
import { useIncident, useIncidentActions, useIncidentTimeline } from './queries'

export default function IncidentDetailPage() {
  const { incidentId = '' } = useParams()
  return (
    <>
      <PageHeader title="Incident details" />
      <Link
        to={ROUTES.incidents.path}
        className="-mt-4 mb-section inline-flex items-center gap-1.5 text-sm text-accent-ink underline-offset-2 hover:underline"
      >
        <ArrowLeft className="size-4" aria-hidden="true" />
        All incidents
      </Link>
      <IncidentView id={incidentId} />
    </>
  )
}

function IncidentView({ id }: { id: string }) {
  const query = useIncident(id)
  if (query.isPending) {
    return (
      <div role="status">
        <span className="sr-only">Loading incident…</span>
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
  return <IncidentBody incident={query.data} />
}

function IncidentBody({ incident }: { incident: IncidentDetail }) {
  const { canWrite } = useAuth()
  const timeline = useIncidentTimeline(incident.id)
  const actions = useIncidentActions(incident.id)
  const closed = incident.status === 'closed'
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-section lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <div className="space-y-section">
        <Card aria-labelledby="incident-title">
          <CardHeader
            title={incident.title}
            titleId="incident-title"
            description={incident.reference}
          />
          <CardBody className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={incident.severity} />
              <StatusBadge status={incident.status} />
              <span className="text-sm text-text-muted">{PRIORITY_LABEL[incident.priority]}</span>
              {incident.origin === 'auto' ? <Badge>Grouped automatically</Badge> : null}
            </div>
            {incident.description ? (
              <p className="whitespace-pre-wrap text-text">{incident.description}</p>
            ) : null}
            <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
              <Item label="Assignee">{incident.assignee?.username ?? 'Unassigned'}</Item>
              <Item label="Opened by">
                {incident.created_by === 'system'
                  ? 'SOC-Lite (automatic grouping)'
                  : incident.created_by}
              </Item>
              <Item label="Opened">
                <time dateTime={incident.created_at}>
                  {formatUtcLongDateTime(incident.created_at)} UTC
                </time>
              </Item>
              <Item label="Last updated">
                <time dateTime={incident.updated_at}>
                  {formatUtcLongDateTime(incident.updated_at)} UTC
                </time>
              </Item>
            </dl>
            {incident.resolution ? (
              <div className="rounded-md bg-surface-sunken p-3 text-sm">
                <p className="font-medium text-text">
                  Resolved: {RESOLUTION_TYPE_LABEL[incident.resolution.type]}
                </p>
                <p className="text-text-muted">
                  by {incident.resolution.resolved_by},{' '}
                  {formatUtcLongDateTime(incident.resolution.resolved_at)} UTC
                </p>
                <p className="mt-1 whitespace-pre-wrap">{incident.resolution.summary}</p>
                {incident.resolution.root_cause ? (
                  <p className="mt-1 whitespace-pre-wrap">
                    <span className="font-medium">Root cause:</span>{' '}
                    {incident.resolution.root_cause}
                  </p>
                ) : null}
              </div>
            ) : null}
            {incident.closure ? (
              <div className="rounded-md bg-surface-sunken p-3 text-sm">
                <p className="font-medium text-text">
                  Closed by {incident.closure.closed_by},{' '}
                  {formatUtcLongDateTime(incident.closure.closed_at)} UTC
                </p>
                <p className="mt-1 whitespace-pre-wrap">{incident.closure.note}</p>
              </div>
            ) : null}
          </CardBody>
        </Card>

        <CorrelationCard incident={incident} />

        <IncidentResponseCard incidentId={incident.id} incidentStatus={incident.status} />

        <Card aria-labelledby="linked-title">
          <CardHeader
            title="Linked alerts"
            titleId="linked-title"
            description="Oldest first. Closing the incident does not change these alerts."
          />
          <CardBody>
            {incident.alerts.length === 0 ? (
              <p className="text-text-muted">No alerts are linked to this incident.</p>
            ) : (
              <Table caption="Alerts linked to this incident">
                <THead>
                  <Tr>
                    <Th>Severity</Th>
                    <Th>Alert</Th>
                    <Th>Status</Th>
                    <Th>Last seen</Th>
                    {canWrite && !closed ? (
                      <Th>
                        <span className="sr-only">Actions</span>
                      </Th>
                    ) : null}
                  </Tr>
                </THead>
                <tbody>
                  {incident.alerts.map((a) => (
                    <Tr key={a.id}>
                      <Td>
                        <SeverityBadge severity={a.severity} />
                      </Td>
                      <Td className="min-w-56">
                        <Link
                          to={`${ROUTES.alerts.path}/${a.id}`}
                          className="font-medium text-accent-ink underline-offset-2 hover:underline"
                        >
                          {a.title}
                        </Link>
                      </Td>
                      <Td>
                        <StatusBadge status={a.status} />
                      </Td>
                      <Td className="whitespace-nowrap text-text-muted">
                        <time dateTime={a.last_seen}>{formatUtcDateTime(a.last_seen)}</time>
                      </Td>
                      {canWrite && !closed ? (
                        <Td>
                          <Button
                            variant="ghost"
                            size="sm"
                            aria-label={`Unlink alert: ${a.title}`}
                            loading={actions.unlink.isPending && actions.unlink.variables === a.id}
                            onClick={() => {
                              actions.unlink.mutate(a.id)
                            }}
                            leadingIcon={<Unlink className="size-4" aria-hidden="true" />}
                          >
                            Unlink
                          </Button>
                        </Td>
                      ) : null}
                    </Tr>
                  ))}
                </tbody>
              </Table>
            )}
            <MutationFeedback mutation={actions.unlink} success="Alert unlinked." />
          </CardBody>
        </Card>
      </div>

      <div className="space-y-section">
        <Card aria-labelledby="manage-title">
          <CardHeader title="Manage" titleId="manage-title" />
          <CardBody>
            {canWrite ? (
              <IncidentActions incident={incident} />
            ) : (
              <p className="text-text-muted">
                You have read-only access. Ask an analyst or admin to change this incident.
              </p>
            )}
          </CardBody>
        </Card>
        <Card aria-labelledby="timeline-title">
          <CardHeader title="Timeline" titleId="timeline-title" description="Newest first" />
          <CardBody>
            <HistorySection query={timeline} label="Incident timeline" />
          </CardBody>
        </Card>
      </div>
    </div>
  )
}

function Item({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="type-overline text-text-subtle">{label}</dt>
      <dd className="mt-0.5 [overflow-wrap:anywhere] text-text">{children}</dd>
    </div>
  )
}
