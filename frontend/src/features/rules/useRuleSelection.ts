import { useCallback } from 'react'
import { useSearchParams } from 'react-router'

/** `?rule=<key>` opens a rule's details; the key is checked against the loaded list, not trusted. */
export function useRuleSelection() {
  const [search, setSearch] = useSearchParams()
  const key = search.get('rule')
  const open = useCallback(
    (next: string) => {
      setSearch((prev) => {
        const out = new URLSearchParams(prev)
        out.set('rule', next)
        return out
      })
    },
    [setSearch],
  )
  const close = useCallback(() => {
    setSearch(
      (prev) => {
        const out = new URLSearchParams(prev)
        out.delete('rule')
        return out
      },
      { replace: true },
    )
  }, [setSearch])
  return { key, open, close }
}
