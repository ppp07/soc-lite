import { RotateCw } from 'lucide-react'

import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardFooter, CardHeader } from '../../components/ui/Card'
import { PageHeader } from '../../components/PageHeader'
import { ROUTES } from '../../routes'
import { ListState } from '../workflow/ListState'
import { Pager } from '../workflow/Pager'
import { useCursorPager } from '../workflow/useListFilters'
import { EventDrawer } from './EventDrawer'
import { EventFilterBar } from './EventFilterBar'
import { EventsTable } from './EventsTable'
import { useEventList } from './queries'
import { useEventFilters } from './useEventFilters'

export default function EventsPage() {
  const state = useEventFilters()
  const { filters, signature, active, anchor, apply, clear, refresh, resolve } = state
  const pager = useCursorPager(`${signature}|${anchor}`)
  const resolved = resolve(pager.cursor)
  const query = useEventList(resolved.query)

  const filterIp = (ip: string) => {
    apply({ ...filters, source_ip: ip })
  }

  return (
    <>
      <PageHeader
        title={ROUTES.events.title}
        description="Normalized security events as stored, newest first. Read-only: nothing here changes an event or acts on a system."
      />
      <EventFilterBar
        // The form restarts from the URL whenever the applied filters change (Back, links, Clear).
        key={signature}
        filters={filters}
        active={active}
        onApply={apply}
        onClear={clear}
      />
      {resolved.defaultedWindow ? (
        <p role="status" className="mb-3 text-sm text-text-muted">
          These filters need a time range, so the last 24 hours is shown. Choose a range to change
          it (at most 7 days).
        </p>
      ) : null}
      <Card>
        <CardHeader
          title="Events"
          description="Times are UTC. Select a time to see the full event and its raw line."
          actions={
            <Button
              variant="secondary"
              size="sm"
              onClick={refresh}
              loading={query.isFetching && !query.isPending}
              leadingIcon={<RotateCw className="size-4" aria-hidden="true" />}
            >
              Refresh
            </Button>
          }
        />
        <CardBody>
          {resolved.problem !== null ? (
            <p role="alert" className="rounded-md bg-coral-soft p-4 text-coral-ink">
              {resolved.problem}
            </p>
          ) : (
            <ListState
              query={query}
              label="events"
              isEmpty={(d) => d.items.length === 0}
              empty={{
                title: 'No events yet',
                message:
                  'Events appear here once a collector or an application sends them to the ingest endpoint.',
              }}
              emptyFiltered={
                active
                  ? {
                      title: 'No events match these filters',
                      message: 'Try removing a filter or choosing a wider time range.',
                    }
                  : undefined
              }
            >
              {(data) => (
                <>
                  <EventsTable items={data.items} onOpen={state.openEvent} onFilterIp={filterIp} />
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
          )}
        </CardBody>
        <CardFooter>
          <Badge>Live data</Badge>
          <span>From the events API. Log content is untrusted and is shown as text.</span>
        </CardFooter>
      </Card>
      {state.eventId !== null ? (
        <EventDrawer id={state.eventId} onClose={state.closeEvent} onFilterIp={filterIp} />
      ) : null}
    </>
  )
}
