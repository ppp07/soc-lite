import { useCallback, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router'

import { PAGE_SIZE, SEVERITY_OPTIONS } from './meta'
import type { ListParams } from '../../api/workflow'

const KEYS = ['status', 'severity', 'assignee', 'from', 'to'] as const
export type FilterKey = (typeof KEYS)[number]
export type Filters = Readonly<Record<FilterKey, string>>

const ASSIGNEE = /^([0-9a-f]{24}|unassigned)$/

/**
 * URL text is untrusted (hand-edited, stale bookmarks): every value must be one the API accepts,
 * otherwise it is treated as "no filter" rather than producing an error page.
 */
export function sanitizeFilters(
  raw: (key: FilterKey) => string | null,
  statuses: readonly string[],
): Filters {
  const pick = (key: FilterKey, ok: (v: string) => boolean) => {
    const value = raw(key) ?? ''
    return ok(value) ? value : ''
  }
  return {
    status: pick('status', (v) => statuses.includes(v)),
    severity: pick('severity', (v) => (SEVERITY_OPTIONS as readonly string[]).includes(v)),
    assignee: pick('assignee', (v) => ASSIGNEE.test(v)),
    from: validDay(raw('from') ?? ''),
    to: validDay(raw('to') ?? ''),
  }
}

/** Filters live in the URL, so a filtered list can be bookmarked, shared and survives Back. */
export function useListFilters(statuses: readonly string[]) {
  const [search, setSearch] = useSearchParams()
  const filters = useMemo<Filters>(
    () => sanitizeFilters((k) => search.get(k), statuses),
    [search, statuses],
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

const DAY = /^\d{4}-\d{2}-\d{2}$/

const MIN_YEAR = 1970
const MAX_YEAR = 9998 // the exclusive `to` bound is the next day: must stay a 4-digit year

/** A real calendar day (yyyy-mm-dd) in a sane range, or ''. URL text must never reach Date. */
export function validDay(value: string): string {
  if (!DAY.test(value)) return ''
  const year = Number(value.slice(0, 4))
  if (year < MIN_YEAR || year > MAX_YEAR) return ''
  const date = new Date(`${value}T00:00:00Z`)
  return Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value ? '' : value
}

/** Filters from the URL become API parameters; bad dates and reversed ranges are ignored. */
export function toListParams(filters: Filters, cursor: string | undefined): ListParams {
  let from = validDay(filters.from)
  let to = validDay(filters.to)
  if (from && to && from > to) {
    from = ''
    to = ''
  }
  return {
    status: filters.status ? [filters.status] : [],
    severity: filters.severity ? [filters.severity] : [],
    assignee: filters.assignee,
    from,
    to,
    cursor,
    limit: PAGE_SIZE,
  }
}
