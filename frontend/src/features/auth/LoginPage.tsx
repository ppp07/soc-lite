import { Navigate, useLocation } from 'react-router'

import { useDocumentTitle } from '../../hooks/useDocumentTitle'
import { DEFAULT_PATH } from '../../routes'
import { LoginForm } from './LoginForm'
import { safeReturnPath } from './returnTo'
import { useAuth } from './useAuth'

/** The one place to sign in. Signed-in visitors are sent on; after login, back to where they were headed. */
export default function LoginPage() {
  const { user, restoring } = useAuth()
  const location = useLocation()
  useDocumentTitle('Sign in')
  const from = safeReturnPath((location.state as { from?: unknown } | null)?.from, DEFAULT_PATH)
  if (user) return <Navigate to={from} replace />
  if (restoring) return null
  return (
    <div className="flex flex-1 items-center justify-center py-4">
      <LoginForm />
    </div>
  )
}
