import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'

import { queryKeys } from '../../api/queryKeys'
import type { IncidentDetail, Priority, ResolutionType } from '../../api/schemas/workflow'
import {
  addIncidentNote,
  assignIncident,
  createIncident,
  getIncident,
  getIncidentTimeline,
  listIncidents,
  setIncidentStatus,
  unlinkIncidentAlert,
  updateIncident,
  type ListParams,
} from '../../api/workflow'

const LIST_POLL_MS = 60_000

export function useIncidentList(params: ListParams) {
  return useQuery({
    queryKey: queryKeys.incidents.liveList(params),
    queryFn: ({ signal }) => listIncidents(params, signal),
    placeholderData: keepPreviousData,
    refetchInterval: LIST_POLL_MS, // a floor under the live stream's instant invalidation
  })
}

export function useIncident(id: string) {
  return useQuery({
    queryKey: queryKeys.incidents.liveDetail(id),
    queryFn: ({ signal }) => getIncident(id, signal),
  })
}

export function useIncidentTimeline(id: string) {
  return useInfiniteQuery({
    queryKey: queryKeys.incidents.liveTimeline(id),
    queryFn: ({ pageParam, signal }) => getIncidentTimeline(id, pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  })
}

/** Creating an incident changes the alert list too (each alert now shows its incident). */
export function useCreateIncident() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: createIncident,
    onSuccess: async (detail) => {
      client.setQueryData(queryKeys.incidents.liveDetail(detail.id), detail)
      await Promise.all([
        client.invalidateQueries({ queryKey: queryKeys.incidents.liveAll() }),
        client.invalidateQueries({ queryKey: queryKeys.alerts.liveAll() }),
      ])
    },
  })
}

export function useIncidentActions(id: string) {
  const client = useQueryClient()
  const refresh = async (detail?: IncidentDetail) => {
    if (detail) client.setQueryData(queryKeys.incidents.liveDetail(id), detail)
    await Promise.all([
      client.invalidateQueries({ queryKey: queryKeys.incidents.liveTimeline(id) }),
      client.invalidateQueries({ queryKey: [...queryKeys.incidents.liveAll(), 'list'] }),
      client.invalidateQueries({ queryKey: queryKeys.alerts.liveAll() }),
    ])
  }
  return {
    update: useMutation({
      mutationFn: (v: { title?: string; description?: string; priority?: Priority }) =>
        updateIncident(id, v),
      onSuccess: refresh,
    }),
    assign: useMutation({
      mutationFn: (assigneeId: string | null) => assignIncident(id, assigneeId),
      onSuccess: refresh,
    }),
    setStatus: useMutation({
      mutationFn: (v: {
        status: string
        note?: string
        resolution?: { type: ResolutionType; summary: string; root_cause?: string }
      }) => setIncidentStatus(id, v),
      onSuccess: refresh,
    }),
    unlink: useMutation({
      mutationFn: (alertId: string) => unlinkIncidentAlert(id, alertId),
      onSuccess: refresh,
    }),
    addNote: useMutation({
      mutationFn: (text: string) => addIncidentNote(id, text),
      onSuccess: () => refresh(),
    }),
  }
}
