import { Navigate, Outlet, useLocation } from 'react-router'

import { ErrorState } from '../../components/ui/ErrorState'
import { LoadingState } from '../../components/LoadingState'
import { LOGIN_PATH, toPath, type LoginState } from './returnTo'
import { useAuth } from './useAuth'

/**
 * Layout-route guard for every protected page: one place, not one sign-in form per page.
 * While a reload is resolved against the refresh cookie it shows a loading state (never a
 * flash of the login page); signed-out visitors, including users whose session just ended, are
 * sent to /login with the page they wanted in router state so login can return them there.
 * This only shapes the UI: the API enforces authentication and roles on every request.
 */
export function RequireAuth() {
  const { user, restoring, restoreFailed, retryRestore } = useAuth()
  const location = useLocation()
  if (user) return <Outlet />
  if (restoring) return <LoadingState />
  if (restoreFailed) {
    return (
      <ErrorState
        title="Can't reach the server"
        message="We could not check whether you are still signed in. Your session has not been ended. Check your connection and try again."
        onRetry={retryRestore}
      />
    )
  }
  const state: LoginState = { from: toPath(location) }
  return <Navigate to={LOGIN_PATH} replace state={state} />
}
