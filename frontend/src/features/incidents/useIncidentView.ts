import { useCallback } from 'react'
import { useSearchParams } from 'react-router'

export type Origin = '' | 'auto' | 'manual'
export type Order = 'newest' | 'oldest'

/** URL text is untrusted: anything else than the values the API accepts means "no choice". */
export const sanitizeOrigin = (raw: string | null): Origin =>
  raw === 'auto' || raw === 'manual' ? raw : ''
export const sanitizeOrder = (raw: string | null): Order => (raw === 'oldest' ? 'oldest' : 'newest')

/** The incident list's own filters (origin, order), kept in the URL beside the shared ones. */
export function useIncidentView() {
  const [search, setSearch] = useSearchParams()
  const origin = sanitizeOrigin(search.get('origin'))
  const order = sanitizeOrder(search.get('order'))
  const set = useCallback(
    (key: 'origin' | 'order', value: string) => {
      setSearch(
        (prev) => {
          const next = new URLSearchParams(prev)
          if (value && value !== 'newest') next.set(key, value)
          else next.delete(key)
          return next
        },
        { replace: true },
      )
    },
    [setSearch],
  )
  return {
    origin,
    order,
    setOrigin: (v: string) => {
      set('origin', v)
    },
    setOrder: (v: string) => {
      set('order', v)
    },
    active: origin !== '' || order !== 'newest',
  }
}
