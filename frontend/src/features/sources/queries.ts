import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import {
  createSource,
  getSource,
  listSources,
  revokeKey,
  updateSource,
  type SourceChange,
  type SourceCreate,
} from '../../api/sources'
import { queryKeys } from '../../api/queryKeys'

export const useSources = () =>
  useQuery({ queryKey: queryKeys.sources.list(), queryFn: ({ signal }) => listSources(signal) })

export const useSource = (id: string | null) =>
  useQuery({
    queryKey: queryKeys.sources.detail(id ?? ''),
    queryFn: ({ signal }) => getSource(id ?? '', signal),
    enabled: id !== null,
  })

/** Everything about sources is re-read after a change; none of these carry a secret. */
export function useInvalidateSources() {
  const client = useQueryClient()
  return () => client.invalidateQueries({ queryKey: queryKeys.sources.all() })
}

export function useCreateSource() {
  const invalidate = useInvalidateSources()
  return useMutation({
    mutationFn: (body: SourceCreate) => createSource(body),
    onSuccess: invalidate,
  })
}

export function useUpdateSource(id: string) {
  const invalidate = useInvalidateSources()
  return useMutation({
    mutationFn: (body: SourceChange) => updateSource(id, body),
    onSuccess: invalidate,
  })
}

export function useRevokeKey() {
  const invalidate = useInvalidateSources()
  const client = useQueryClient()
  return useMutation({
    mutationFn: (keyId: string) => revokeKey(keyId),
    onSuccess: async () => {
      await invalidate()
      await client.invalidateQueries({ queryKey: queryKeys.apiKeys.list() })
    },
  })
}
