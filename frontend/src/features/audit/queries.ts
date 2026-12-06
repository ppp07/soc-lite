import { keepPreviousData, useQuery } from '@tanstack/react-query'

import { listAudit, type AuditQuery } from '../../api/audit'
import { queryKeys } from '../../api/queryKeys'

/**
 * Every search that starts a result set is itself recorded by the server (`audit.read`, once per
 * search; ADR-0016). So nothing here may fetch on its own: no refetch on focus, reconnect or mount,
 * no polling, and the data never goes stale by itself. Going back to a page already seen is served
 * from memory and is not a new search. A new search happens only when the user applies filters or
 * presses Refresh.
 */
export function useAuditList(query: AuditQuery, search: number) {
  return useQuery({
    // `search` identifies one deliberate search, so an explicit "search again" is a new key.
    queryKey: queryKeys.audit.list({ ...query, search }),
    queryFn: ({ signal }) => listAudit(query, signal),
    staleTime: Infinity,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    refetchOnMount: false,
    refetchInterval: false,
    placeholderData: keepPreviousData,
  })
}
