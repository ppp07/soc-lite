import { useQueryClient } from '@tanstack/react-query'
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'

import { login, logout, logoutConfirmed, refreshSession, type TokenResponse } from '../../api/auth'
import {
  getAccessToken,
  refreshAccessToken,
  setAccessToken,
  setRefresher,
  setUnauthorizedHandler,
} from '../../api/session'
import type { Role, SessionUser } from '../../api/schemas/workflow'
import {
  AuthContext,
  WrongRoleError,
  type AuthState,
  type EndedSession,
  type SignedInUser,
  type SignInOptions,
} from './AuthContext'

/** Renew the access token this far (fraction) through its life, and never more often than this. */
const RENEW_AT = 0.8
const MIN_RENEW_MS = 5_000
/**
 * Pauses between renewal attempts after a TRANSIENT failure (offline, server trouble). Bounded:
 * after the last one we stop scheduling and stay signed in; the next request that gets a 401
 * (or the browser coming back online) tries again. Only a definite "session over" signs out.
 */
const RENEW_RETRY_MS = [10_000, 20_000, 40_000, 80_000, 160_000] as const

/**
 * Holds the signed-in user. The access token itself lives in api/session.ts (memory only); the
 * session survives reloads through the HttpOnly refresh cookie, which JavaScript never sees.
 * Signing out, or the session ending for good, also empties the query cache so nothing from the
 * previous session can be shown to the next one. Roles here only shape the UI; the API enforces
 * them, and each refresh re-reads the role from the server.
 */
export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [user, setUser] = useState<SessionUser | null>(null)
  const [restoring, setRestoring] = useState(true)
  const [restoreFailed, setRestoreFailed] = useState(false)
  const [endedSession, setEndedSession] = useState<EndedSession | null>(null)
  const userRef = useRef<{ id: string; role: Role } | null>(null)
  const failures = useRef(0)
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const stopTimer = useCallback(() => {
    if (timer.current !== null) clearTimeout(timer.current)
    timer.current = null
  }, [])

  const clearSession = useCallback(
    (reason?: EndedSession['reason']) => {
      stopTimer()
      setAccessToken(null)
      if (reason !== undefined && userRef.current !== null) {
        setEndedSession({ userId: userRef.current.id, role: userRef.current.role, reason })
      }
      userRef.current = null
      setUser(null)
      queryClient.clear()
    },
    [queryClient, stopTimer],
  )

  // Mutually recursive with `apply`: a successful refresh schedules the next one.
  const scheduleRef = useRef<(ms: number) => void>(() => undefined)

  const apply = useCallback((response: TokenResponse) => {
    setAccessToken(response.access_token)
    userRef.current = { id: response.user.id, role: response.user.role }
    setUser(response.user)
    scheduleRef.current(Math.max(response.expires_in * 1000 * RENEW_AT, MIN_RENEW_MS))
  }, [])

  useEffect(() => {
    scheduleRef.current = (ms: number) => {
      stopTimer()
      timer.current = setTimeout(() => {
        refreshAccessToken().then(
          (token) => {
            if (token === null) clearSession('expired') // the session really ended (revoked/expired)
          },
          () => {
            // Transient (offline, server trouble): stay signed in and try again, a bounded
            // number of times.
            const pause = RENEW_RETRY_MS[failures.current]
            failures.current += 1
            if (pause !== undefined) scheduleRef.current(pause)
          },
        )
      }, ms)
    }
  }, [clearSession, stopTimer])

  useEffect(() => {
    setUnauthorizedHandler(() => {
      clearSession('expired')
    })
    setRefresher(async () => {
      const response = await refreshSession()
      if (response === null) return null
      apply(response)
      return response.access_token
    })
    return () => {
      setUnauthorizedHandler(null)
      setRefresher(null)
      stopTimer()
    }
  }, [clearSession, apply, stopTimer])

  // Restore the session after a reload from the refresh cookie (if there is one). State is only
  // set once the attempt settles, so the first render already says "restoring".
  const attemptRestore = useCallback(
    () =>
      refreshAccessToken().then(
        () => {
          setRestoring(false)
        },
        () => {
          // Could not even ask (offline/server down): say so, never pretend to be signed out.
          setRestoring(false)
          setRestoreFailed(true)
        },
      ),
    [],
  )

  useEffect(() => {
    void attemptRestore()
  }, [attemptRestore])

  const retryRestore = useCallback(() => {
    setRestoring(true)
    setRestoreFailed(false)
    void attemptRestore()
  }, [attemptRestore])

  // Coming back online is a good moment to renew a session whose renewal kept failing.
  useEffect(() => {
    const onOnline = () => {
      if (getAccessToken() === null) return
      failures.current = 0
      void refreshAccessToken().catch(() => undefined)
    }
    window.addEventListener('online', onOnline)
    return () => {
      window.removeEventListener('online', onOnline)
    }
  }, [])

  const signIn = useCallback(
    async (username: string, password: string, options?: SignInOptions): Promise<SignedInUser> => {
      const response = await login(username, password)
      if (options?.requireRole !== undefined && response.user.role !== options.requireRole) {
        // Authenticated, but not for this entry point: revoke the refresh family the login just
        // started (the same call as signing out) and never expose the session to the UI. Local
        // state is cleared whatever the server says; the outcome is reported, not assumed.
        const revoked = await logoutConfirmed()
        clearSession()
        throw new WrongRoleError(revoked)
      }
      apply(response)
      return { id: response.user.id, username: response.user.username, role: response.user.role }
    },
    [apply, clearSession],
  )

  const signOut = useCallback(() => {
    void logout() // revoke server-side; the cookie is HttpOnly, so only the server can clear it
    clearSession('signed-out')
  }, [clearSession])

  const retryRevocation = useCallback(() => logoutConfirmed(), [])

  const value = useMemo<AuthState>(
    () => ({
      user,
      restoring,
      restoreFailed,
      retryRestore,
      canWrite: user?.role === 'analyst' || user?.role === 'admin',
      isAdmin: user?.role === 'admin',
      endedSession,
      signIn,
      signOut,
      retryRevocation,
    }),
    [user, restoring, restoreFailed, retryRestore, endedSession, signIn, signOut, retryRevocation],
  )
  return <AuthContext value={value}>{children}</AuthContext>
}
