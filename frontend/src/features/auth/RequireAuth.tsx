import type { ReactNode } from 'react'

import { ErrorState } from '../../components/ui/ErrorState'
import { LoadingState } from '../../components/LoadingState'
import { LoginForm } from './LoginForm'
import { useAuth } from './useAuth'

/** Shows the page body for a signed-in user, the sign-in form otherwise. */
export function RequireAuth({ children }: { children: ReactNode }) {
  const { user, restoring, restoreFailed, retryRestore } = useAuth()
  // After a reload, wait for the refresh cookie to be tried before showing the sign-in form.
  if (restoring && !user) return <LoadingState />
  if (!user && restoreFailed) {
    return (
      <ErrorState
        title="Can't reach the server"
        message="We could not check whether you are still signed in. Your session has not been ended. Check your connection and try again."
        onRetry={retryRestore}
      />
    )
  }
  return user ? children : <LoginForm />
}
