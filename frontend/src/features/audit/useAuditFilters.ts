import { useCallback, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router'

import {
  hasActiveFilter,
  resolveQuery,
  sanitizeFilters,
  toSearchParams,
  type Filters,
} from './filters'

/**
 * Filters live in the URL, so a view can be bookmarked, shared and survives Back. Only identifiers,
 * enums and times are ever written there. Cursors stay in memory.
 */
export function useAuditFilters() {
  const [search, setSearch] = useSearchParams()
  const filters = useMemo<Filters>(() => sanitizeFilters((k) => search.get(k)), [search])
  const signature = useMemo(() => toSearchParams(filters).toString(), [filters])
  // "Now" for relative ranges is fixed until the filters change or the user refreshes.
  const [anchor, setAnchor] = useState(() => Date.now())

  const apply = useCallback(
    (next: Filters) => {
      setSearch(toSearchParams(next), { replace: true })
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
  }
}
