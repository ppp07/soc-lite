import { useQuery } from '@tanstack/react-query'

import { queryKeys } from '../../api/queryKeys'
import { listAssignable } from '../../api/workflow'
import { useAuth } from '../auth/useAuth'

/** People a case can be assigned to. Only analysts and admins can read the directory. */
export function useAssignableUsers() {
  const { canWrite } = useAuth()
  return useQuery({
    queryKey: queryKeys.users.assignable(),
    queryFn: ({ signal }) => listAssignable(signal),
    enabled: canWrite,
    staleTime: 5 * 60_000,
  })
}
