import { Link, Navigate, useLocation } from 'react-router'

import { useDocumentTitle } from '../../hooks/useDocumentTitle'
import { AuthForm } from './AuthForm'
import { AuthScreen } from './AuthScreen'
import { destinationAfterSignIn } from './destination'
import { ADMIN_LOGIN_PATH, readLoginState } from './returnTo'
import { useAuth } from './useAuth'

/**
 * The analyst sign-in (`/login`), also where anyone with an account may sign in. Signed-in
 * visitors are sent on: to the page they were headed for if it is a safe in-app path and the same
 * person is returning, otherwise to the landing page for the role the server reported.
 */
export default function LoginPage() {
  const { user, restoring, endedSession } = useAuth()
  const location = useLocation()
  useDocumentTitle('Sign in')
  if (user) {
    const { from } = readLoginState(location.state)
    return <Navigate to={destinationAfterSignIn(user, from, endedSession, 'analyst')} replace />
  }
  if (restoring) return null
  return (
    <AuthScreen
      variant="analyst"
      overline="Security operations"
      headline="Detections, alerts and incidents, in one calm workspace."
      description="SOC-Lite collects security events from your servers and applications, applies detection rules, and helps analysts triage alerts and manage incidents."
      caption="events → rules → alerts → incidents"
    >
      <AuthForm
        title="Sign in"
        description="Use the account an administrator created for you."
        submitLabel="Sign in"
        note="Your session renews while you work and ends after a period of inactivity. Sign out when you use a shared computer."
        footer={
          <p className="text-center text-sm text-text-muted">
            Administrator?{' '}
            <Link
              to={ADMIN_LOGIN_PATH}
              className="inline-block py-1.5 font-medium text-accent-ink underline underline-offset-2"
            >
              Administrator sign-in
            </Link>
          </p>
        }
      />
    </AuthScreen>
  )
}
