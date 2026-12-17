import { ShieldOff } from 'lucide-react'
import { Link, Navigate, useLocation } from 'react-router'

import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { LinkButton } from '../../components/ui/LinkButton'
import { useDocumentTitle } from '../../hooks/useDocumentTitle'
import { DEFAULT_PATH } from '../../routes'
import { AuthForm } from './AuthForm'
import { AuthScreen } from './AuthScreen'
import { destinationAfterSignIn } from './destination'
import { LOGIN_PATH, readLoginState } from './returnTo'
import { useAuth } from './useAuth'

const WRONG_ROLE_UNCONFIRMED =
  'This account does not have administrator access. This device is signed out, but we could not confirm that the server ended the session.'

const WRONG_ROLE =
  'This account does not have administrator access, so you have been signed out. Use the analyst sign-in instead.'

/**
 * The administrator entrance (`/login/admin`). It is a different door, not a different lock:
 * it uses the same form and the same /auth/login. Only an account the SERVER reports as admin
 * keeps its session here; any other account is signed out again through the normal revocation.
 * Every administrative API call is still authorized by the server regardless of how you got in.
 */
export default function AdminLoginPage() {
  const { user, restoring, signOut, endedSession } = useAuth()
  const location = useLocation()
  useDocumentTitle('Administrator sign-in')
  if (user?.role === 'admin') {
    const { from } = readLoginState(location.state)
    return <Navigate to={destinationAfterSignIn(user, from, endedSession, 'admin')} replace />
  }
  if (restoring) return null
  const otherEntrance = (
    <p className="text-center text-sm text-text-muted">
      <Link
        to={LOGIN_PATH}
        className="inline-block py-1.5 font-medium text-accent-ink underline underline-offset-2"
      >
        ← Analyst sign-in
      </Link>
    </p>
  )
  return (
    <AuthScreen
      variant="admin"
      overline="Administrator access"
      headline="Users, sources and the audit trail."
      description="Create accounts and assign roles, issue API keys, manage log sources and review the audit log. Administrative actions are recorded."
      caption="audit log · append-only · every change attributed"
    >
      {user ? (
        <>
          <Card className="w-full" aria-labelledby="admin-denied-title">
            <CardHeader
              title="Administrator sign-in"
              titleAs="h1"
              titleId="admin-denied-title"
              description={`You are signed in as ${user.username} (${user.role}).`}
            />
            <CardBody className="space-y-4">
              <p className="flex animate-fade-in items-start gap-2 rounded-md bg-coral-soft p-3 text-coral-ink forced-colors:border">
                <ShieldOff className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                <span>This account does not have administrator access.</span>
              </p>
              <div className="flex flex-wrap gap-2">
                <LinkButton to={DEFAULT_PATH}>Go to the dashboard</LinkButton>
                <Button variant="secondary" onClick={signOut}>
                  Sign out
                </Button>
              </div>
            </CardBody>
          </Card>
          {otherEntrance}
        </>
      ) : (
        <AuthForm
          title="Administrator sign-in"
          description="For administrators. Administrative actions are recorded in the audit log."
          submitLabel="Sign in as administrator"
          requireRole="admin"
          wrongRoleMessage={WRONG_ROLE}
          wrongRoleUnconfirmedMessage={WRONG_ROLE_UNCONFIRMED}
          note="Your session renews while you work and ends after a period of inactivity."
          footer={otherEntrance}
        />
      )}
    </AuthScreen>
  )
}
