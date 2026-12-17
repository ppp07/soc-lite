import { Compass } from 'lucide-react'

import { Wordmark } from '../components/Wordmark'
import { LinkButton } from '../components/ui/LinkButton'
import { SkipLink } from '../layouts/SkipLink'
import { useDocumentTitle } from '../hooks/useDocumentTitle'
import { LOGIN_PATH } from '../features/auth/returnTo'

/**
 * Not-found for visitors who are not signed in. Deliberately outside AppShell: it shows no
 * application navigation, only a way to the public sign-in page.
 */
export default function PublicNotFoundPage() {
  useDocumentTitle('Page not found')
  return (
    <div className="min-h-dvh bg-bg">
      <SkipLink />
      <main
        id="main"
        tabIndex={-1}
        className="mx-auto grid min-h-dvh max-w-xl content-center gap-5 px-gutter py-section outline-none"
      >
        <Wordmark />
        <div>
          <p className="type-overline text-text-subtle">Error 404</p>
          <h1 className="mt-1 text-2xl text-text">Page not found</h1>
        </div>
        <p className="flex items-start gap-3 text-text-muted">
          <Compass className="mt-0.5 size-5 shrink-0 text-accent" aria-hidden="true" />
          That page doesn’t exist, or you may need to sign in to see it.
        </p>
        <div>
          <LinkButton to={LOGIN_PATH}>Go to sign in</LinkButton>
        </div>
      </main>
    </div>
  )
}
