import { createContext } from 'react'

import type { Role, SessionUser } from '../../api/schemas/workflow'

/** The minimum identity a presentation component needs after signing in. No tokens, no email. */
export type SignedInUser = Pick<SessionUser, 'id' | 'username' | 'role'>

export interface SignInOptions {
  /**
   * Only admit this role. If the server reports a different one the session is revoked through
   * the normal sign-out flow, never kept, and `WrongRoleError` is thrown.
   */
  requireRole?: Role
}

/**
 * The server authenticated the account, but its role is not the one this entry point admits.
 * `revoked` is true only if the server acknowledged ending the session it had just started; when
 * false, the local state is cleared but the server-side session may still be live.
 */
export class WrongRoleError extends Error {
  readonly revoked: boolean
  constructor(revoked: boolean) {
    super('This account does not have the access this sign-in requires')
    this.name = 'WrongRoleError'
    this.revoked = revoked
  }
}

/** How the last session ended; lets the login page avoid handing one user's page to the next. */
export interface EndedSession {
  userId: string
  role: Role
  reason: 'signed-out' | 'expired'
}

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
  endedSession: EndedSession | null
  /** Resolves to the minimum identity of the account the server authenticated. */
  signIn: (username: string, password: string, options?: SignInOptions) => Promise<SignedInUser>
  signOut: () => void
  /** Ask the server again to end the session of the last wrong-portal attempt. True = acknowledged. */
  retryRevocation: () => Promise<boolean>
}

/** The default is "signed out", so components and tests work without a provider. */
export const AuthContext = createContext<AuthState>({
  user: null,
  restoring: false,
  restoreFailed: false,
  retryRestore: () => undefined,
  canWrite: false,
  isAdmin: false,
  endedSession: null,
  signIn: () => Promise.reject(new Error('AuthProvider is not mounted')),
  signOut: () => undefined,
  retryRevocation: () => Promise.resolve(false),
})
