import type { UseQueryResult } from '@tanstack/react-query'
import { Inbox } from 'lucide-react'
import type { ReactNode } from 'react'

import { describeError } from '../../api/errors'
import { ErrorState } from '../../components/ui/ErrorState'
import { Skeleton } from '../../components/ui/Skeleton'

interface ListStateProps<T> {
  query: UseQueryResult<T>
  label: string
  isEmpty: (data: T) => boolean
  empty: { title: string; message: ReactNode }
  /** Shown instead of `empty` when filters are applied. */
  emptyFiltered?: { title: string; message: ReactNode } | undefined
  children: (data: T) => ReactNode
}

/** Loading, error, empty and success for a list, in one place. */
export function ListState<T>({
  query,
  label,
  isEmpty,
  empty,
  emptyFiltered,
  children,
}: ListStateProps<T>) {
  if (query.isPending) {
    return (
      <div role="status">
        <span className="sr-only">Loading {label}…</span>
        <div aria-hidden="true" className="space-y-3">
          {Array.from({ length: 5 }, (_, i) => (
            <Skeleton key={i} className="h-12 w-full" />
          ))}
        </div>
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
  if (isEmpty(query.data)) {
    const text = emptyFiltered ?? empty
    return (
      <div className="flex items-start gap-3 rounded-md bg-surface-sunken p-4">
        <Inbox className="mt-0.5 size-5 shrink-0 text-text-subtle" aria-hidden="true" />
        <div>
          <p className="font-medium text-text">{text.title}</p>
          <p className="mt-0.5 text-text-muted">{text.message}</p>
        </div>
      </div>
    )
  }
  return (
    <div aria-busy={query.isPlaceholderData || undefined}>
      {query.isPlaceholderData ? (
        <p role="status" className="mb-2 text-sm text-text-subtle">
          Updating…
        </p>
      ) : null}
      <div className={query.isPlaceholderData ? 'opacity-60' : undefined}>
        {children(query.data)}
      </div>
    </div>
  )
}
