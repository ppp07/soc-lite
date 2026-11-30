import { createContext } from 'react'

import type { SessionUser } from '../../api/schemas/workflow'

export interface AuthState {
  user: SessionUser | null
  /** analyst or admin: may change alerts and incidents. Viewers are read-only. */
  canWrite: boolean
  isAdmin: boolean
  signIn: (username: string, password: string) => Promise<void>
  signOut: () => void
}

/** The default is "signed out", so components and tests work without a provider. */
export const AuthContext = createContext<AuthState>({
  user: null,
  canWrite: false,
  isAdmin: false,
  signIn: () => Promise.reject(new Error('AuthProvider is not mounted')),
  signOut: () => undefined,
})
