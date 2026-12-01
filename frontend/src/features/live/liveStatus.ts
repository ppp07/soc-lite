import { useSyncExternalStore } from 'react'

import type { StreamState } from '../../api/stream'

/** Tiny external store: the stream runner writes, any component may read. */
let state: StreamState = 'stopped'
const listeners = new Set<() => void>()

export function setLiveStatus(next: StreamState): void {
  if (state === next) return
  state = next
  listeners.forEach((l) => {
    l()
  })
}

export const useLiveStatus = (): StreamState =>
  useSyncExternalStore(
    (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    () => state,
    () => 'stopped',
  )
