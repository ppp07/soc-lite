import { useCallback, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router'

import { PAGE_SIZE } from './meta'
import type { ListParams } from '../../api/workflow'

const KEYS = ['status', 'severity', 'assignee', 'from', 'to'] as const
export type FilterKey = (typeof KEYS)[number]
export type Filters = Readonly<Record<FilterKey, string>>

/** Filters live in the URL, so a filtered list can be bookmarked, shared and survives Back. */
export function useListFilters() {
  const [search, setSearch] = useSearchParams()
  const filters = useMemo<Filters>(
    () => Object.fromEntries(KEYS.map((k) => [k, search.get(k) ?? ''])) as Filters,
    [search],
  )
  const setFilter = useCallback(
    (key: FilterKey, value: string) => {
      setSearch(
        (prev) => {
          const next = new URLSearchParams(prev)
          if (value) next.set(key, value)
          else next.delete(key)
          return next
        },
        { replace: true },
      )
    },
    [setSearch],
  )
  const clear = useCallback(() => {
    setSearch({}, { replace: true })
  }, [setSearch])
  const active = KEYS.some((k) => filters[k] !== '')
  const signature = KEYS.map((k) => filters[k]).join('|')
  return { filters, setFilter, clear, active, signature }
}

/** Cursor pagination with Previous/Next. The stack resets whenever `resetKey` changes. */
export function useCursorPager(resetKey: string) {
  const [state, setState] = useState<{ key: string; stack: readonly string[] }>({
    key: resetKey,
    stack: [],
  })
  const stack = state.key === resetKey ? state.stack : []
  return {
    cursor: stack.at(-1),
    pageNumber: stack.length + 1,
    hasPrevious: stack.length > 0,
    next: (cursor: string) => {
      setState({ key: resetKey, stack: [...stack, cursor] })
    },
    previous: () => {
      setState({ key: resetKey, stack: stack.slice(0, -1) })
    },
  }
}

export const toListParams = (filters: Filters, cursor: string | undefined): ListParams => ({
  status: filters.status ? [filters.status] : [],
  severity: filters.severity ? [filters.severity] : [],
  assignee: filters.assignee,
  from: filters.from,
  to: filters.to,
  cursor,
  limit: PAGE_SIZE,
})
