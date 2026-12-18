import { Suspense } from 'react'
import { Outlet } from 'react-router'

import { Wordmark } from '../components/Wordmark'
import { SkipLink } from './SkipLink'

/**
 * Frame for the sign-in pages. It is deliberately NOT AppShell: a signed-out visitor sees no
 * sidebar, no top bar, no data-source label and no links into the application. Each page renders
 * its own <main id="main"> (the skip link targets it).
 */
export default function AuthLayout() {
  return (
    <div className="min-h-dvh bg-bg">
      <SkipLink />
      <Suspense
        fallback={
          <div role="status" aria-live="polite" className="grid min-h-dvh place-items-center">
            <span className="sr-only">Loading sign-in…</span>
            <Wordmark className="animate-pulse" />
          </div>
        }
      >
        <Outlet />
      </Suspense>
    </div>
  )
}
