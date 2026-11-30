import type { UseInfiniteQueryResult, InfiniteData } from '@tanstack/react-query'

import { describeError } from '../../api/errors'
import type { ActivityPageData } from '../../api/schemas/workflow'
import { Button } from '../../components/ui/Button'
import { ErrorState } from '../../components/ui/ErrorState'
import { Skeleton } from '../../components/ui/Skeleton'
import { ActivityList } from './ActivityList'

/** Notes and action history with "load earlier" paging. */
export function HistorySection({
  query,
  label,
}: {
  query: UseInfiniteQueryResult<InfiniteData<ActivityPageData>>
  label: string
}) {
  if (query.isPending) {
    return (
      <div role="status">
        <span className="sr-only">Loading {label}…</span>
        <Skeleton className="h-16 w-full" />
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
        onRetry={() => {
          void query.refetch()
        }}
      />
    )
  }
  const items = query.data.pages.flatMap((p) => p.items)
  return (
    <>
      <ActivityList items={items} label={label} />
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
          Load earlier activity
        </Button>
      ) : null}
    </>
  )
}
