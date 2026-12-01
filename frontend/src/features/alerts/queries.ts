import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'

import { queryKeys } from '../../api/queryKeys'
import type { AlertDetail, AlertResolutionReason } from '../../api/schemas/workflow'
import {
  acknowledgeAlert,
  addAlertNote,
  assignAlert,
  getAlert,
  getAlertHistory,
  listAlerts,
  reopenAlert,
  setAlertStatus,
  type ListParams,
} from '../../api/workflow'

const LIST_POLL_MS = 60_000

export function useAlertList(params: ListParams) {
  return useQuery({
    queryKey: queryKeys.alerts.liveList(params),
    queryFn: ({ signal }) => listAlerts(params, signal),
    placeholderData: keepPreviousData,
    refetchInterval: LIST_POLL_MS, // a floor under the live stream's instant invalidation
  })
}

export function useAlert(id: string) {
  return useQuery({
    queryKey: queryKeys.alerts.liveDetail(id),
    queryFn: ({ signal }) => getAlert(id, signal),
  })
}

export function useAlertHistory(id: string) {
  return useInfiniteQuery({
    queryKey: queryKeys.alerts.liveHistory(id),
    queryFn: ({ pageParam, signal }) => getAlertHistory(id, pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  })
}

/** All the actions available on one alert. Each refreshes the detail, the history and the lists. */
export function useAlertActions(id: string) {
  const client = useQueryClient()
  const refresh = async (detail?: AlertDetail) => {
    if (detail) client.setQueryData(queryKeys.alerts.liveDetail(id), detail)
    await Promise.all([
      client.invalidateQueries({ queryKey: queryKeys.alerts.liveHistory(id) }),
      client.invalidateQueries({ queryKey: [...queryKeys.alerts.liveAll(), 'list'] }),
      // An alert's incident link and assignee show up on incident pages too.
      client.invalidateQueries({ queryKey: queryKeys.incidents.liveAll() }),
    ])
  }
  return {
    acknowledge: useMutation({ mutationFn: () => acknowledgeAlert(id), onSuccess: refresh }),
    setStatus: useMutation({
      mutationFn: (v: { status: string; resolution?: AlertResolutionReason; note?: string }) =>
        setAlertStatus(id, v),
      onSuccess: refresh,
    }),
    reopen: useMutation({
      mutationFn: (reason: string) => reopenAlert(id, reason),
      onSuccess: refresh,
    }),
    assign: useMutation({
      mutationFn: (assigneeId: string | null) => assignAlert(id, assigneeId),
      onSuccess: refresh,
    }),
    addNote: useMutation({
      mutationFn: (text: string) => addAlertNote(id, text),
      onSuccess: () => refresh(),
    }),
  }
}
