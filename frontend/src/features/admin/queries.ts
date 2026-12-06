import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { queryKeys } from '../../api/queryKeys'
import { listApiKeys, listUsers, updateUser, type UserChange } from '../../api/users'
import { revokeKey } from '../../api/sources'

export const useUsers = () =>
  useQuery({ queryKey: queryKeys.users.list(), queryFn: ({ signal }) => listUsers(signal) })

export const useApiKeys = () =>
  useQuery({ queryKey: queryKeys.apiKeys.list(), queryFn: ({ signal }) => listApiKeys(signal) })

/** Role and active state only: no password or email goes through this mutation. */
export function useUpdateUser() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (v: { id: string; change: UserChange }) => updateUser(v.id, v.change),
    onSuccess: () => client.invalidateQueries({ queryKey: queryKeys.users.all() }),
  })
}

export function useRevokeApiKey() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => revokeKey(id),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: queryKeys.apiKeys.list() })
      await client.invalidateQueries({ queryKey: queryKeys.sources.all() })
    },
  })
}
