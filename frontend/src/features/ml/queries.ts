import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { getMlStatus, startMlRun, submitMlFeedback } from '../../api/ml'
import { queryKeys } from '../../api/queryKeys'
import type { MlFeedbackVerdict } from '../../api/schemas/workflow'

export function useMlStatus() {
  return useQuery({
    queryKey: queryKeys.ml.status(),
    queryFn: ({ signal }) => getMlStatus(signal),
    // A background run finishes on its own; poll quickly only while one is in progress.
    refetchInterval: (query) => (query.state.data?.running ? 2_000 : 60_000),
  })
}

export function useStartMlRun() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: startMlRun,
    onSuccess: () => client.invalidateQueries({ queryKey: queryKeys.ml.status() }),
  })
}

export function useMlFeedback(alertId: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (v: { verdict: MlFeedbackVerdict; note?: string }) =>
      submitMlFeedback(alertId, v.verdict, v.note),
    onSuccess: () => client.invalidateQueries({ queryKey: queryKeys.ml.status() }),
  })
}
