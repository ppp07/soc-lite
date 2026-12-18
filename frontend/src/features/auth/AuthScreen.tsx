import type { ReactNode } from 'react'

import { Wordmark } from '../../components/Wordmark'
import { cx } from '../../lib/cx'

type Variant = 'analyst' | 'admin'

interface AuthScreenProps {
  variant: Variant
  /** Small uppercase label above the headline. */
  overline: string
  headline: string
  description: string
  /** One technical line in the monospace face. */
  caption: string
  /** The form column: the card and what sits under it. */
  children: ReactNode
}

/** Concentric sighting rings echoing the wordmark. Decorative, static, drawn in CSS-variable strokes. */
function Rings({ variant }: { variant: Variant }) {
  const stroke = variant === 'admin' ? 'var(--color-panel-line)' : 'var(--color-border-strong)'
  return (
    <svg
      viewBox="0 0 320 320"
      aria-hidden="true"
      focusable="false"
      className="pointer-events-none absolute -right-24 -bottom-24 size-[26rem] animate-settle max-lg:hidden forced-colors:hidden"
    >
      <g fill="none" stroke={stroke} strokeWidth="1">
        <circle cx="160" cy="160" r="150" />
        <circle cx="160" cy="160" r="110" />
        <circle cx="160" cy="160" r="70" />
        <path d="M160 0v34M160 286v34M0 160h34M286 160h34" strokeLinecap="round" />
      </g>
      <circle cx="160" cy="160" r="5" fill="var(--color-coral-bright)" />
    </svg>
  )
}

/**
 * Two-part composition for the sign-in pages: an editorial panel (compact above the form on a
 * narrow screen, a side column from `lg`) and the form column, which is the page's <main>. The
 * administrator variant swaps the ivory panel for deep teal; layout, type and form are the same.
 */
export function AuthScreen({
  variant,
  overline,
  headline,
  description,
  caption,
  children,
}: AuthScreenProps) {
  const admin = variant === 'admin'
  return (
    <div className="grid min-h-dvh lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
      <aside
        aria-label={admin ? 'About administrator access' : 'About SOC-Lite'}
        className={cx(
          'relative flex flex-col gap-10 overflow-hidden px-gutter py-6 lg:justify-between lg:px-12 lg:py-10',
          admin
            ? 'bg-panel text-panel-text'
            : 'border-b border-border bg-surface-sunken lg:border-r lg:border-b-0',
        )}
      >
        <Wordmark tone={admin ? 'inverse' : 'default'} />
        <div className="max-w-md animate-rise-in">
          {admin ? <div aria-hidden="true" className="mb-5 h-px w-12 bg-coral-bright" /> : null}
          <p
            className={cx(
              'flex items-center gap-2 type-overline',
              admin ? 'text-panel-muted' : 'text-accent-ink',
            )}
          >
            {admin ? null : (
              <span aria-hidden="true" className="size-1.5 rounded-full bg-coral-bright" />
            )}
            {overline}
          </p>
          <p
            className={cx(
              'mt-3 type-display text-2xl text-balance lg:text-4xl',
              admin ? 'text-panel-text' : 'text-text',
            )}
          >
            {headline}
          </p>
          <p
            className={cx(
              'mt-4 text-base max-lg:hidden',
              admin ? 'text-panel-muted' : 'text-text-muted',
            )}
          >
            {description}
          </p>
        </div>
        <p
          className={cx(
            'type-data text-xs max-lg:hidden',
            admin ? 'text-panel-muted' : 'text-text-subtle',
          )}
        >
          {caption}
        </p>
        <Rings variant={variant} />
      </aside>
      <main
        id="main"
        tabIndex={-1}
        className="flex items-center justify-center px-gutter py-section outline-none lg:py-10"
      >
        <div className="w-full max-w-md animate-rise-in space-y-5">{children}</div>
      </main>
    </div>
  )
}
