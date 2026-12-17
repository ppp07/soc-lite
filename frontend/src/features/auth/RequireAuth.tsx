import { Navigate, Outlet, useLocation } from 'react-router'

import { ErrorState } from '../../components/ui/ErrorState'
import { LoadingState } from '../../components/LoadingState'
import { ADMIN_LOGIN_PATH, LOGIN_PATH, toPath, type LoginState } from './returnTo'
import { useAuth } from './useAuth'

/**
 * Layout-route guard for every protected page: one place, not one sign-in form per page.
 * While a reload is resolved against the refresh cookie it shows a loading state (never a
 * flash of the login page); signed-out visitors, including users whose session just ended, are
 * sent to /login with the page they wanted in router state so login can return them there.
 * This only shapes the UI: the API enforces authentication and roles on every request.
 */
export function RequireAuth() {
  const { user, restoring, restoreFailed, retryRestore, endedSession } = useAuth()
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
  // After an explicit sign-out the page just left is not carried over: whoever signs in next
  // starts at their own landing page. An expired session keeps it (so the same person can
  // resume, checked at sign-in) and says why; an expired administrator goes back to the
  // administrator entrance.
  const state: LoginState =
    endedSession === null
      ? { from: toPath(location) }
      : endedSession.reason === 'signed-out'
        ? { reason: 'signed-out' }
        : { from: toPath(location), reason: 'expired' }
  const target = endedSession?.role === 'admin' ? ADMIN_LOGIN_PATH : LOGIN_PATH
  return <Navigate to={target} replace state={state} />
}
