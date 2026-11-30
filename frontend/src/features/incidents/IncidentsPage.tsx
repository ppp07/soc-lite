import { Link } from 'react-router'

import { Badge } from '../../components/ui/Badge'
import { Card, CardBody, CardFooter, CardHeader } from '../../components/ui/Card'
import { SeverityBadge } from '../../components/ui/SeverityBadge'
import { StatusBadge } from '../../components/ui/StatusBadge'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { PageHeader } from '../../components/PageHeader'
import { formatUtcDateTime } from '../../lib/format'
import { ROUTES } from '../../routes'
import { RequireAuth } from '../auth/RequireAuth'
import { FilterBar } from '../workflow/FilterBar'
import { ListState } from '../workflow/ListState'
import { Pager } from '../workflow/Pager'
import { INCIDENT_STATUS_OPTIONS, PRIORITY_LABEL } from '../workflow/meta'
import { toListParams, useCursorPager, useListFilters } from '../workflow/useListFilters'
import { useIncidentList } from './queries'

export default function IncidentsPage() {
  return (
    <>
      <PageHeader
        title={ROUTES.incidents.title}
        description="Investigations that group related alerts, with a timeline, notes and a recorded resolution."
      />
      <RequireAuth>
        <IncidentsList />
      </RequireAuth>
    </>
  )
}

function IncidentsList() {
  const { filters, setFilter, clear, active, signature } = useListFilters(INCIDENT_STATUS_OPTIONS)
  const pager = useCursorPager(signature)
  const query = useIncidentList(toListParams(filters, pager.cursor))
  return (
    <>
      <FilterBar
        label="Filter incidents"
        filters={filters}
        statuses={INCIDENT_STATUS_OPTIONS}
        active={active}
        onChange={setFilter}
        onClear={clear}
      />
      <Card>
        <CardHeader title="Incidents" description="Newest first. Times are UTC." />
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
              active
                ? {
                    title: 'No incidents match these filters',
                    message: 'Try removing a filter or widening the date range.',
                  }
                : undefined
            }
          >
            {(data) => (
              <>
                <Table caption="Incidents, newest first">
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
                        <Td className="min-w-64 font-medium">{i.title}</Td>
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
