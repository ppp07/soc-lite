import { useQueryClient } from '@tanstack/react-query'
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'

import { login } from '../../api/auth'
import { setAccessToken, setUnauthorizedHandler } from '../../api/session'
import type { SessionUser } from '../../api/schemas/workflow'
import { AuthContext, type AuthState } from './AuthContext'

/**
 * Holds the signed-in user. The token itself lives in api/session.ts (memory only). Signing out,
 * or the server rejecting the token, also empties the query cache so nothing from the previous
 * session can be shown to the next one. Roles here only shape the UI; the API enforces them.
 */
export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [user, setUser] = useState<SessionUser | null>(null)

  const clearSession = useCallback(() => {
    setAccessToken(null)
    setUser(null)
    queryClient.clear()
  }, [queryClient])

  useEffect(() => {
    setUnauthorizedHandler(clearSession)
    return () => {
      setUnauthorizedHandler(null)
    }
  }, [clearSession])

  const signIn = useCallback(async (username: string, password: string) => {
    const response = await login(username, password)
    setAccessToken(response.access_token)
    setUser(response.user)
  }, [])

  const value = useMemo<AuthState>(
    () => ({
      user,
      canWrite: user?.role === 'analyst' || user?.role === 'admin',
      isAdmin: user?.role === 'admin',
      signIn,
      signOut: clearSession,
    }),
    [user, signIn, clearSession],
  )
  return <AuthContext value={value}>{children}</AuthContext>
}
