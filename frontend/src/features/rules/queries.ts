import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { listRules, updateRule, type RuleChange } from '../../api/rules'
import { queryKeys } from '../../api/queryKeys'
import type { Rule } from '../../api/schemas/rules'

export function useRules() {
  return useQuery({
    queryKey: queryKeys.rules.list(),
    queryFn: ({ signal }) => listRules(signal),
  })
}

/** PATCH one rule. On success the answer replaces the cached rule, then the list is re-read. */
export function useUpdateRule(key: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (change: RuleChange) => updateRule(key, change),
    onSuccess: (rule) => {
      client.setQueryData<{ items: Rule[] }>(queryKeys.rules.list(), (old) =>
        old ? { items: old.items.map((r) => (r.key === rule.key ? rule : r)) } : old,
      )
      return client.invalidateQueries({ queryKey: queryKeys.rules.all() })
    },
  })
}
