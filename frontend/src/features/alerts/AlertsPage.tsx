import { ShieldPlus } from 'lucide-react'
import { useId, useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router'

import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardFooter, CardHeader } from '../../components/ui/Card'
import { Field, TextInput } from '../../components/ui/Field'
import { SeverityBadge } from '../../components/ui/SeverityBadge'
import { StatusBadge } from '../../components/ui/StatusBadge'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { PageHeader } from '../../components/PageHeader'
import { formatNumber, formatUtcDateTime } from '../../lib/format'
import { ROUTES } from '../../routes'
import { useAuth } from '../auth/useAuth'
import { IpEventsLink } from '../events/EventLinks'
import { useCreateIncident } from '../incidents/queries'
import { FilterBar } from '../workflow/FilterBar'
import { ListState } from '../workflow/ListState'
import { MutationFeedback } from '../workflow/MutationFeedback'
import { Pager } from '../workflow/Pager'
import { ALERT_STATUS_OPTIONS } from '../workflow/meta'
import { toListParams, useCursorPager, useListFilters } from '../workflow/useListFilters'
import { useAlertList } from './queries'

export default function AlertsPage() {
  return (
    <>
      <PageHeader
        title={ROUTES.alerts.title}
        description="Detections from the rules engine. Open one to see its evidence, then acknowledge, assign, annotate or escalate it."
      />
      <AlertsList />
    </>
  )
}

function AlertsList() {
  const { canWrite } = useAuth()
  const { filters, setFilter, clear, active, signature } = useListFilters(ALERT_STATUS_OPTIONS)
  const pager = useCursorPager(signature)
  const query = useAlertList(toListParams(filters, pager.cursor))
  // The selection belongs to one page of one filtered list: changing either clears it.
  const scope = `${signature}|${pager.cursor ?? ''}`
  const [selection, setSelection] = useState<{ scope: string; ids: ReadonlySet<string> }>({
    scope,
    ids: new Set(),
  })
  // Only alerts still shown and still free can be selected: one that disappears from the page
  // or is linked to an incident by someone else (after a refetch) drops out automatically.
  const selectable = new Set(
    (query.data?.items ?? []).filter((a) => a.incident == null).map((a) => a.id),
  )
  const selected: ReadonlySet<string> = new Set(
    selection.scope === scope ? [...selection.ids].filter((id) => selectable.has(id)) : [],
  )

  const toggle = (id: string) => {
    const next = new Set(selected)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    setSelection({ scope, ids: next })
  }

  return (
    <>
      <FilterBar
        label="Filter alerts"
        filters={filters}
        statuses={ALERT_STATUS_OPTIONS}
        active={active}
        onChange={setFilter}
        onClear={clear}
      />
      {canWrite && selected.size > 0 ? (
        <CreateIncidentPanel
          alertIds={[...selected]}
          onClear={() => {
            setSelection({ scope, ids: new Set() })
          }}
        />
      ) : null}
      <Card>
        <CardHeader title="Alerts" description="Newest first. Times are UTC." />
        <CardBody>
          <ListState
            query={query}
            label="alerts"
            isEmpty={(d) => d.items.length === 0}
            empty={{
              title: 'No alerts yet',
              message:
                'Alerts appear here when the detection engine finds suspicious activity in ingested events.',
            }}
            emptyFiltered={
              active
                ? {
                    title: 'No alerts match these filters',
                    message: 'Try removing a filter or widening the date range.',
                  }
                : undefined
            }
          >
            {(data) => (
              <>
                <Table caption="Alerts, newest first">
                  <THead>
                    <Tr>
                      {canWrite ? (
                        <Th>
                          <span className="sr-only">Select</span>
                        </Th>
                      ) : null}
                      <Th>Severity</Th>
                      <Th>Alert</Th>
                      <Th>Source</Th>
                      <Th>Status</Th>
                      <Th>Assignee</Th>
                      <Th>Incident</Th>
                      <Th>Last seen</Th>
                    </Tr>
                  </THead>
                  <tbody>
                    {data.items.map((a) => (
                      <Tr key={a.id}>
                        {canWrite ? (
                          <Td>
                            <input
                              type="checkbox"
                              className="size-5 accent-accent"
                              aria-label={`Select alert: ${a.title}`}
                              checked={selected.has(a.id)}
                              disabled={a.incident != null}
                              title={
                                a.incident ? `Already part of ${a.incident.reference}` : undefined
                              }
                              onChange={() => {
                                toggle(a.id)
                              }}
                            />
                          </Td>
                        ) : null}
                        <Td>
                          <SeverityBadge severity={a.severity} />
                        </Td>
                        <Td className="min-w-64">
                          <Link
                            to={`${ROUTES.alerts.path}/${a.id}`}
                            className="font-medium text-accent-ink underline-offset-2 hover:underline"
                          >
                            {a.title}
                          </Link>
                          <p className="type-data text-xs text-text-subtle">
                            {a.source === 'ml' ? 'ML · ' : ''}
                            {a.rule_key} · {formatNumber(a.count)}{' '}
                            {a.count === 1 ? 'event' : 'events'}
                          </p>
                        </Td>
                        <Td mono className="whitespace-nowrap">
                          {a.entities.ips[0] ? (
                            <IpEventsLink
                              ip={a.entities.ips[0]}
                              window={{ from: a.first_seen, to: a.last_seen }}
                            />
                          ) : (
                            (a.entities.users[0] ?? '—')
                          )}
                        </Td>
                        <Td>
                          <StatusBadge status={a.status} />
                        </Td>
                        <Td className="whitespace-nowrap">{a.assignee?.username ?? '—'}</Td>
                        <Td className="whitespace-nowrap">
                          {a.incident ? (
                            <Link
                              to={`${ROUTES.incidents.path}/${a.incident.id}`}
                              className="type-data text-accent-ink underline-offset-2 hover:underline"
                            >
                              {a.incident.reference}
                            </Link>
                          ) : (
                            '—'
                          )}
                        </Td>
                        <Td className="whitespace-nowrap text-text-muted">
                          <time dateTime={a.last_seen}>{formatUtcDateTime(a.last_seen)}</time>
                        </Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
                <Pager
                  page={pager.pageNumber}
                  hasPrevious={pager.hasPrevious}
                  hasNext={data.next_cursor !== null}
                  busy={query.isFetching}
                  onPrevious={pager.previous}
                  onNext={() => {
                    if (data.next_cursor) pager.next(data.next_cursor)
                  }}
                />
              </>
            )}
          </ListState>
        </CardBody>
        <CardFooter>
          <Badge>Live data</Badge>
          <span>From the detection engine. Nothing here takes action on your systems.</span>
        </CardFooter>
      </Card>
    </>
  )
}

function CreateIncidentPanel({ alertIds, onClear }: { alertIds: string[]; onClear: () => void }) {
  const id = useId()
  const navigate = useNavigate()
  const create = useCreateIncident()
  const [title, setTitle] = useState('')

  const submit = (event: FormEvent) => {
    event.preventDefault()
    create.mutate(
      { title: title.trim(), alert_ids: alertIds },
      {
        onSuccess: (incident) => {
          onClear()
          void navigate(`${ROUTES.incidents.path}/${incident.id}`)
        },
      },
    )
  }

  return (
    <Card className="mb-4" aria-label="Create incident">
      <CardBody>
        <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
          <Field
            label={`Incident title (${alertIds.length} alert${alertIds.length === 1 ? '' : 's'} selected)`}
            htmlFor={id}
            className="min-w-64 flex-1"
          >
            <TextInput
              id={id}
              required
              minLength={3}
              maxLength={200}
              value={title}
              onChange={(e) => {
                setTitle(e.target.value)
              }}
            />
          </Field>
          <Button
            type="submit"
            loading={create.isPending}
            disabled={title.trim().length < 3}
            leadingIcon={<ShieldPlus className="size-4" aria-hidden="true" />}
          >
            Create incident
          </Button>
          <Button variant="ghost" onClick={onClear}>
            Clear selection
          </Button>
        </form>
        <MutationFeedback mutation={create} success="Incident created." />
      </CardBody>
    </Card>
  )
}
