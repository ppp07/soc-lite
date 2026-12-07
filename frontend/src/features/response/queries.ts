import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'

import { queryKeys } from '../../api/queryKeys'
import {
  createPlaybook,
  decideExecution,
  getExecution,
  getPlaybook,
  launchPlaybook,
  listActions,
  listExecutions,
  listPlaybooks,
  updatePlaybook,
  type ExecutionParams,
  type PlaybookBody,
} from '../../api/response'
import type { ExecutionDetail } from '../../api/schemas/response'

const POLL_MS = 30_000
const ACTIVE = new Set(['pending_approval', 'approved', 'running'])

export const useActions = () =>
  useQuery({ queryKey: queryKeys.response.actions(), queryFn: ({ signal }) => listActions(signal) })

export const usePlaybooks = (params: { enabled?: boolean; applicableTo?: string } = {}) =>
  useQuery({
    queryKey: queryKeys.response.playbooks(params),
    queryFn: ({ signal }) => listPlaybooks(params, signal),
    placeholderData: keepPreviousData,
  })

export const usePlaybook = (id: string) =>
  useQuery({
    queryKey: queryKeys.response.playbook(id),
    queryFn: ({ signal }) => getPlaybook(id, signal),
    enabled: id !== 'new',
  })

export function useExecutions(params: Omit<ExecutionParams, 'cursor'>) {
  return useInfiniteQuery({
    queryKey: queryKeys.response.executions(params),
    queryFn: ({ pageParam, signal }) => listExecutions({ ...params, cursor: pageParam }, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    refetchInterval: POLL_MS,
  })
}

/** Polls while an execution is still moving, so progress and a late approval show up. */
export const useExecution = (id: string) =>
  useQuery({
    queryKey: queryKeys.response.execution(id),
    queryFn: ({ signal }) => getExecution(id, signal),
    refetchInterval: (q) => (q.state.data && ACTIVE.has(q.state.data.status) ? 5_000 : false),
  })

export function useExecutionActions(onChanged?: (detail: ExecutionDetail) => void) {
  const client = useQueryClient()
  const refresh = async (detail: ExecutionDetail) => {
    client.setQueryData(queryKeys.response.execution(detail.id), detail)
    await Promise.all([
      client.invalidateQueries({ queryKey: [...queryKeys.response.all(), 'executions'] }),
      client.invalidateQueries({ queryKey: queryKeys.incidents.liveTimeline(detail.incident.id) }),
    ])
    onChanged?.(detail)
  }
  const options = (verb: 'approve' | 'reject' | 'cancel' | 'run') => ({
    mutationFn: (v: { id: string; note?: string }) => decideExecution(v.id, verb, v.note),
    onSuccess: refresh,
  })
  return {
    approve: useMutation(options('approve')),
    reject: useMutation(options('reject')),
    cancel: useMutation(options('cancel')),
    run: useMutation(options('run')),
  }
}

export function useLaunch(incidentId: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (v: { playbookId: string; note?: string }) =>
      launchPlaybook(incidentId, v.playbookId, v.note),
    onSuccess: async (detail) => {
      client.setQueryData(queryKeys.response.execution(detail.id), detail)
      await Promise.all([
        client.invalidateQueries({ queryKey: [...queryKeys.response.all(), 'executions'] }),
        client.invalidateQueries({ queryKey: queryKeys.incidents.liveTimeline(incidentId) }),
      ])
    },
  })
}

export function usePlaybookSave(id: string | null) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (v: { body: PlaybookBody; expectedVersion?: number }) =>
      id === null || v.expectedVersion === undefined
        ? createPlaybook(v.body)
        : updatePlaybook(id, { ...v.body, expected_version: v.expectedVersion }),
    onSuccess: async (saved) => {
      client.setQueryData(queryKeys.response.playbook(saved.id), saved)
      await client.invalidateQueries({ queryKey: [...queryKeys.response.all(), 'playbooks'] })
    },
  })
}
