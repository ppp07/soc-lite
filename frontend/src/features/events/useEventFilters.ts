import { useCallback, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router'

import {
  EVENT_ID,
  FILTER_KEYS,
  hasActiveFilter,
  resolveQuery,
  sanitizeFilters,
  toSearchParams,
  type Filters,
} from './filters'

/**
 * Filters and the open event live in the URL, so a view can be bookmarked, shared and survives
 * Back. Only search terms and one event id are ever written there (never a cursor, a token or
 * any account data). Cursors stay in memory: they are positions inside one result set.
 */
export function useEventFilters() {
  const [search, setSearch] = useSearchParams()
  const filters = useMemo<Filters>(() => sanitizeFilters((k) => search.get(k)), [search])
  const rawEvent = search.get('event') ?? ''
  const eventId = EVENT_ID.test(rawEvent) ? rawEvent : null
  // "Now" for relative ranges is fixed until the filters change or the user refreshes, so the
  // pages of one result set agree on their window. (Lazy initial value: not read during render.)
  const [anchor, setAnchor] = useState(() => Date.now())

  const apply = useCallback(
    (next: Filters) => {
      setSearch(
        (prev) => {
          const params = toSearchParams(next)
          const event = prev.get('event')
          if (event) params.set('event', event)
          return params
        },
        { replace: true },
      )
      setAnchor(Date.now())
    },
    [setSearch],
  )
  const clear = useCallback(() => {
    setSearch({}, { replace: true })
    setAnchor(Date.now())
  }, [setSearch])
  const refresh = useCallback(() => {
    setAnchor(Date.now())
  }, [])
  /** Opening an event adds a history entry, so Back closes it. */
  const openEvent = useCallback(
    (id: string) => {
      if (!EVENT_ID.test(id)) return
      setSearch((prev) => {
        const next = new URLSearchParams(prev)
        next.set('event', id)
        return next
      })
    },
    [setSearch],
  )
  const closeEvent = useCallback(() => {
    setSearch(
      (prev) => {
        const next = new URLSearchParams(prev)
        next.delete('event')
        return next
      },
      { replace: true },
    )
  }, [setSearch])

  const signature = FILTER_KEYS.map((k) => filters[k]).join('|')
  const resolve = useCallback(
    (cursor?: string) => resolveQuery(filters, anchor, cursor),
    [filters, anchor],
  )
  return {
    filters,
    signature,
    active: hasActiveFilter(filters),
    anchor,
    apply,
    clear,
    refresh,
    resolve,
    eventId,
    openEvent,
    closeEvent,
  }
}
