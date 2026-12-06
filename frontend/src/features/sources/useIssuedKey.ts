import { useCallback, useEffect, useRef, useState } from 'react'
import { useLocation } from 'react-router'

import type { ApiKeyCreated } from '../../api/schemas/sources'
import { useAuth } from '../auth/useAuth'

/** The key is cleared after this long without the user touching the dialog. */
export const KEY_IDLE_MS = 2 * 60 * 1000

export interface IssuedKey {
  /** What it was issued for, for the dialog's heading. Never the key. */
  sourceName: string
  keyName: string
  /** The secret. Lives only in this state: not in a URL, cache, storage or log. */
  value: string
  prefix: string
  /** Where focus goes when the dialog closes: a control that still exists and is enabled. */
  returnFocus: HTMLElement | null
}

export type KeyEnd = 'closed' | 'idle' | 'signed-out'

/**
 * Holds a newly issued API key in component state, and nowhere else, and clears it on every way it
 * can go away: the dialog closing, the page or route unmounting, sign-out, and two minutes without
 * activity. `touch()` restarts the idle timer. The value is deliberately not returned by any
 * mutation hook, so React Query's caches never see it.
 */
export function useIssuedKey() {
  const { user } = useAuth()
  const [issued, setIssued] = useState<IssuedKey | null>(null)
  const [ended, setEnded] = useState<KeyEnd | null>(null)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)

  const stop = useCallback(() => {
    clearTimeout(timer.current)
    timer.current = undefined
  }, [])

  const clear = useCallback(
    (why: KeyEnd) => {
      stop()
      setIssued(null)
      setEnded(why === 'closed' ? null : why)
    },
    [stop],
  )

  const touch = useCallback(() => {
    stop()
    timer.current = setTimeout(() => {
      clear('idle')
    }, KEY_IDLE_MS)
  }, [clear, stop])

  const show = useCallback(
    (sourceName: string, created: ApiKeyCreated, returnFocus: HTMLElement | null = null) => {
      setEnded(null)
      setIssued({
        sourceName,
        keyName: created.name,
        value: created.api_key,
        prefix: created.key_prefix,
        returnFocus,
      })
      touch()
    },
    [touch],
  )

  // Sign-out (or a different user) ends the key, even if the page stays mounted for a moment.
  const userId = user?.id ?? null
  const firstUser = useRef(userId)
  useEffect(() => {
    if (userId === null || userId !== firstUser.current) {
      clear('signed-out')
      firstUser.current = userId
    }
  }, [userId, clear])

  // Any navigation (a link, Back, Forward) ends the key too, even within this page.
  const { key: locationKey } = useLocation()
  const lastLocation = useRef(locationKey)
  useEffect(() => {
    if (lastLocation.current !== locationKey) {
      lastLocation.current = locationKey
      clear('closed')
    }
  }, [locationKey, clear])

  // Leaving the page (navigation, unmount) clears the timer; the state goes with the component.
  useEffect(() => stop, [stop])

  return {
    issued,
    ended,
    show,
    touch,
    close: () => {
      clear('closed')
    },
    dismissNotice: () => {
      setEnded(null)
    },
  }
}
