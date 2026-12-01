import { createContext } from 'react'

import type { SessionUser } from '../../api/schemas/workflow'

export interface AuthState {
  user: SessionUser | null
  /** True while a reload is being resolved against the refresh cookie. */
  restoring: boolean
  /** The refresh cookie could not be tried (offline/server trouble): the session is unknown. */
  restoreFailed: boolean
  retryRestore: () => void
  /** analyst or admin: may change alerts and incidents. Viewers are read-only. */
  canWrite: boolean
  isAdmin: boolean
  signIn: (username: string, password: string) => Promise<void>
  signOut: () => void
}

/** The default is "signed out", so components and tests work without a provider. */
export const AuthContext = createContext<AuthState>({
  user: null,
  restoring: false,
  restoreFailed: false,
  retryRestore: () => undefined,
  canWrite: false,
  isAdmin: false,
  signIn: () => Promise.reject(new Error('AuthProvider is not mounted')),
  signOut: () => undefined,
})
