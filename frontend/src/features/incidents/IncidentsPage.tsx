import { Link } from 'react-router'

import { Badge } from '../../components/ui/Badge'
import { Card, CardBody, CardFooter, CardHeader } from '../../components/ui/Card'
import { SeverityBadge } from '../../components/ui/SeverityBadge'
import { StatusBadge } from '../../components/ui/StatusBadge'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { PageHeader } from '../../components/PageHeader'
import { formatUtcDateTime } from '../../lib/format'
import { ROUTES } from '../../routes'
import { Field, Select } from '../../components/ui/Field'
import { FilterBar } from '../workflow/FilterBar'
import { ListState } from '../workflow/ListState'
import { Pager } from '../workflow/Pager'
import { INCIDENT_STATUS_OPTIONS, PRIORITY_LABEL } from '../workflow/meta'
import { toListParams, useCursorPager, useListFilters } from '../workflow/useListFilters'
import { useIncidentList } from './queries'
import { useIncidentView } from './useIncidentView'

export default function IncidentsPage() {
  return (
    <>
      <PageHeader
        title={ROUTES.incidents.title}
        description="Investigations that group related alerts, with a timeline, notes and a recorded resolution."
      />
      <IncidentsList />
    </>
  )
}

function IncidentsList() {
  const { filters, setFilter, clear, active, signature } = useListFilters(INCIDENT_STATUS_OPTIONS)
  const view = useIncidentView()
  const pager = useCursorPager(`${signature}|${view.origin}|${view.order}`)
  const query = useIncidentList({
    ...toListParams(filters, pager.cursor),
    origin: view.origin || undefined,
    sort: view.order === 'oldest' ? 'created_at' : '-created_at',
  })
  const anyActive = active || view.active
  return (
    <>
      <form
        role="search"
        aria-label="Incident view"
        onSubmit={(e) => {
          e.preventDefault()
        }}
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-6"
      >
        <Field label="Origin" htmlFor="incident-origin">
          <Select
            id="incident-origin"
            value={view.origin}
            onChange={(e) => {
              view.setOrigin(e.target.value)
            }}
          >
            <option value="">All incidents</option>
            <option value="auto">Grouped automatically</option>
            <option value="manual">Created by an analyst</option>
          </Select>
        </Field>
        <Field label="Order" htmlFor="incident-order">
          <Select
            id="incident-order"
            value={view.order}
            onChange={(e) => {
              view.setOrder(e.target.value)
            }}
          >
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
          </Select>
        </Field>
      </form>
      <FilterBar
        label="Filter incidents"
        filters={filters}
        statuses={INCIDENT_STATUS_OPTIONS}
        active={anyActive}
        onChange={setFilter}
        onClear={() => {
          clear()
        }}
      />
      <Card>
        <CardHeader
          title="Incidents"
          description={`${view.order === 'oldest' ? 'Oldest' : 'Newest'} first. Times are UTC.`}
        />
        <CardBody>
          <ListState
            query={query}
            label="incidents"
            isEmpty={(d) => d.items.length === 0}
            empty={{
              title: 'No incidents yet',
              message: (
                <>
                  Select one or more alerts on the{' '}
                  <Link
                    to={ROUTES.alerts.path}
                    className="text-accent-ink underline underline-offset-2"
                  >
                    Alerts page
                  </Link>{' '}
                  and choose “Create incident”.
                </>
              ),
            }}
            emptyFiltered={
              anyActive
                ? {
                    title: 'No incidents match these filters',
                    message: 'Try removing a filter or widening the date range.',
                  }
                : undefined
            }
          >
            {(data) => (
              <>
                <Table caption={`Incidents, ${view.order} first`}>
                  <THead>
                    <Tr>
                      <Th>Reference</Th>
                      <Th>Incident</Th>
                      <Th>Severity</Th>
                      <Th>Priority</Th>
                      <Th>Status</Th>
                      <Th>Assignee</Th>
                      <Th numeric>Alerts</Th>
                      <Th>Updated</Th>
                    </Tr>
                  </THead>
                  <tbody>
                    {data.items.map((i) => (
                      <Tr key={i.id}>
                        <Td className="whitespace-nowrap">
                          <Link
                            to={`${ROUTES.incidents.path}/${i.id}`}
                            className="type-data font-medium text-accent-ink underline-offset-2 hover:underline"
                          >
                            {i.reference}
                          </Link>
                        </Td>
                        <Td className="min-w-64 font-medium">
                          {i.title}
                          {i.origin === 'auto' ? (
                            <span className="ml-2 align-middle">
                              <Badge>Auto</Badge>
                            </span>
                          ) : null}
                        </Td>
                        <Td>
                          <SeverityBadge severity={i.severity} />
                        </Td>
                        <Td className="whitespace-nowrap">{PRIORITY_LABEL[i.priority]}</Td>
                        <Td>
                          <StatusBadge status={i.status} />
                        </Td>
                        <Td className="whitespace-nowrap">{i.assignee?.username ?? '—'}</Td>
                        <Td numeric>{i.alert_count}</Td>
                        <Td className="whitespace-nowrap text-text-muted">
                          <time dateTime={i.updated_at}>{formatUtcDateTime(i.updated_at)}</time>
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
          <span>Closing an incident never changes its alerts.</span>
        </CardFooter>
      </Card>
    </>
  )
}
