import { RotateCw } from 'lucide-react'
import { useMemo, useState } from 'react'

import type { AuditRecord } from '../../api/schemas/audit'
import { PageHeader } from '../../components/PageHeader'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardFooter, CardHeader } from '../../components/ui/Card'
import { ROUTES } from '../../routes'
import { useUsers } from '../admin/queries'
import { ListState } from '../workflow/ListState'
import { Pager } from '../workflow/Pager'
import { useCursorPager } from '../workflow/useListFilters'
import { AuditDrawer } from './AuditDrawer'
import { AuditFilterBar } from './AuditFilterBar'
import { AuditTable } from './AuditTable'
import { useAuditList } from './queries'
import { useAuditFilters } from './useAuditFilters'

export default function AuditPage() {
  const { filters, signature, active, anchor, apply, clear, refresh, resolve } = useAuditFilters()
  const pager = useCursorPager(`${signature}|${anchor}`)
  const query = useAuditList(resolve(pager.cursor), anchor)
  const [selected, setSelected] = useState<AuditRecord | null>(null)

  // Names for the actor column. Best effort: the id is shown while this loads or if it fails.
  const users = useUsers()
  const names = useMemo(
    () => new Map((users.data?.items ?? []).map((u) => [u.id, u.username])),
    [users.data],
  )

  return (
    <>
      <PageHeader
        title={ROUTES.audit.title}
        description="Who did what, to what, and when. Read-only and append-only: nothing on this page, or in the API, can change or delete a record."
      />
      <aside
        aria-label="About audit searches"
        className="mb-4 rounded-md border border-border bg-surface-sunken p-3 text-sm text-text-muted"
      >
        Starting a search is itself recorded as <code className="type-data">audit.read</code>, once
        per search, with only the filters you used and the number of records returned. Moving
        between pages is not recorded, and this page never searches by itself: it does not refresh
        on its own.
      </aside>
      <AuditFilterBar
        key={signature}
        filters={filters}
        active={active}
        onApply={apply}
        onClear={clear}
      />
      <Card>
        <CardHeader
          title="Audit records"
          description="Newest first. Times are UTC. Select a time to see the full record."
          actions={
            <Button
              variant="secondary"
              size="sm"
              onClick={refresh}
              loading={query.isFetching && !query.isPending}
              leadingIcon={<RotateCw className="size-4" aria-hidden="true" />}
            >
              Search again
            </Button>
          }
        />
        <CardBody>
          <ListState
            query={query}
            label="audit records"
            isEmpty={(d) => d.items.length === 0}
            empty={{
              title: 'No audit records yet',
              message: 'Records appear here as people sign in and change things.',
            }}
            emptyFiltered={
              active
                ? {
                    title: 'No records match these filters',
                    message: 'Try removing a filter or choosing a wider time range.',
                  }
                : undefined
            }
          >
            {(data) => (
              <>
                <AuditTable items={data.items} names={names} onOpen={setSelected} />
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
          <span>
            From the audit API. Read-only, append-only; details are sanitised and secrets are never
            shown.
          </span>
        </CardFooter>
      </Card>
      {selected !== null ? (
        <AuditDrawer
          record={selected}
          names={names}
          onClose={() => {
            setSelected(null)
          }}
        />
      ) : null}
    </>
  )
}
