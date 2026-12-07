import type { UseInfiniteQueryResult, InfiniteData } from '@tanstack/react-query'
import { Link } from 'react-router'

import { describeError } from '../../api/errors'
import type { Execution } from '../../api/schemas/response'
import { Button } from '../../components/ui/Button'
import { ErrorState } from '../../components/ui/ErrorState'
import { Skeleton } from '../../components/ui/Skeleton'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { formatUtcDateTime } from '../../lib/format'
import { ROUTES } from '../../routes'
import { SimulatedBadge } from './SimulationNotice'
import { ExecutionStatusBadge } from './StatusBadges'

interface Page {
  items: Execution[]
  next_cursor: string | null
}

/** Execution table with loading, error (retry), empty and "load more" handled in one place. */
export function ExecutionList({
  query,
  caption,
  empty,
  showIncident = true,
}: {
  query: UseInfiniteQueryResult<InfiniteData<Page>>
  caption: string
  empty: { title: string; message: string }
  showIncident?: boolean
}) {
  if (query.isPending) {
    return (
      <div role="status">
        <span className="sr-only">Loading executions…</span>
        <Skeleton className="h-24 w-full" />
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
  const items = query.data.pages.flatMap((p) => p.items)
  if (items.length === 0) {
    return (
      <div className="rounded-md bg-surface-sunken p-4">
        <p className="font-medium text-text">{empty.title}</p>
        <p className="mt-0.5 text-text-muted">{empty.message}</p>
      </div>
    )
  }
  return (
    <>
      <Table caption={caption}>
        <THead>
          <Tr>
            <Th>Run</Th>
            <Th>Playbook</Th>
            {showIncident ? <Th>Incident</Th> : null}
            <Th>Status</Th>
            <Th>Requested by</Th>
            <Th>Requested</Th>
          </Tr>
        </THead>
        <tbody>
          {items.map((e) => (
            <Tr key={e.id}>
              <Td className="whitespace-nowrap">
                <Link
                  to={`${ROUTES.response.path}/executions/${e.id}`}
                  className="font-medium text-accent-ink underline-offset-2 hover:underline"
                >
                  {e.reference}
                </Link>{' '}
                <SimulatedBadge />
              </Td>
              <Td className="min-w-40 [overflow-wrap:anywhere]">
                {e.playbook.name} <span className="text-text-subtle">v{e.playbook.version}</span>
              </Td>
              {showIncident ? (
                <Td className="whitespace-nowrap">
                  <Link
                    to={`${ROUTES.incidents.path}/${e.incident.id}`}
                    className="text-accent-ink underline-offset-2 hover:underline"
                  >
                    {e.incident.reference}
                  </Link>
                </Td>
              ) : null}
              <Td>
                <ExecutionStatusBadge status={e.status} />
              </Td>
              <Td>{e.requested_by.username}</Td>
              <Td className="whitespace-nowrap text-text-muted">
                <time dateTime={e.requested_at}>{formatUtcDateTime(e.requested_at)}</time>
              </Td>
            </Tr>
          ))}
        </tbody>
      </Table>
      {query.hasNextPage ? (
        <Button
          variant="secondary"
          size="sm"
          className="mt-4"
          loading={query.isFetchingNextPage}
          onClick={() => {
            void query.fetchNextPage()
          }}
        >
          Load more
        </Button>
      ) : null}
    </>
  )
}
