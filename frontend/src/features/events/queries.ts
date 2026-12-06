import { keepPreviousData, useQuery } from '@tanstack/react-query'

import { getEvent, listEvents, type EventQuery } from '../../api/events'
import { queryKeys } from '../../api/queryKeys'

/** `query` is null while the filters cannot be sent: nothing is requested. */
export function useEventList(query: EventQuery | null) {
  return useQuery({
    queryKey: queryKeys.events.list(query ?? {}),
    queryFn: ({ signal }) => {
      if (query === null) throw new Error('unreachable: the query is disabled without parameters')
      return listEvents(query, signal)
    },
    enabled: query !== null,
    placeholderData: keepPreviousData,
  })
}

export function useEvent(id: string | null) {
  return useQuery({
    queryKey: queryKeys.events.detail(id ?? ''),
    queryFn: ({ signal }) => getEvent(id ?? '', signal),
    enabled: id !== null,
  })
}
