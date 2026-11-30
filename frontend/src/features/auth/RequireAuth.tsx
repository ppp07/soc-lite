import type { ReactNode } from 'react'

import { LoginForm } from './LoginForm'
import { useAuth } from './useAuth'

/** Shows the page body for a signed-in user, the sign-in form otherwise. */
export function RequireAuth({ children }: { children: ReactNode }) {
  const { user } = useAuth()
  return user ? children : <LoginForm />
}
