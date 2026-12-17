import AppShell from '../layouts/AppShell'
import { useAuth } from '../features/auth/useAuth'
import NotFoundPage from './NotFoundPage'
import PublicNotFoundPage from './PublicNotFoundPage'

/**
 * The one catch-all route. Signed in: the usual not-found page inside the application shell.
 * Signed out: a standalone page with no navigation. While a reload is being resolved against the
 * refresh cookie it shows a loading state, never a flash of the wrong version.
 */
export default function NotFoundRoute() {
  const { user, restoring } = useAuth()
  if (restoring) {
    return (
      <div role="status" aria-live="polite" className="grid min-h-dvh place-items-center">
        <span className="sr-only">Loading page…</span>
      </div>
    )
  }
  return user ? (
    <AppShell>
      <NotFoundPage />
    </AppShell>
  ) : (
    <PublicNotFoundPage />
  )
}
