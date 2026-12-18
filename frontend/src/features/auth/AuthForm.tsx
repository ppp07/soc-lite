import { Eye, EyeOff, LogIn } from 'lucide-react'
import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { useLocation } from 'react-router'

import { describeError, isApiError } from '../../api/errors'
import type { Role } from '../../api/schemas/workflow'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { Field, TextInput } from '../../components/ui/Field'
import { WrongRoleError } from './AuthContext'
import { readLoginState } from './returnTo'
import { useAuth } from './useAuth'

function loginMessage(error: unknown): string {
  if (isApiError(error) && error.status === 401) return 'Incorrect username or password.'
  if (isApiError(error) && error.status === 429)
    return 'Too many sign-in attempts. Wait a minute and try again.'
  return describeError(error).message
}

interface AuthFormProps {
  title: string
  description: ReactNode
  submitLabel: string
  /** Admit only this role; anyone else the server authenticates is signed out again (see signIn). */
  requireRole?: Role
  /** Shown when `requireRole` turns an authenticated account away and the server confirmed ending its session. */
  wrongRoleMessage?: string
  /** Shown instead when the server did NOT acknowledge ending that session. Must not claim it did. */
  wrongRoleUnconfirmedMessage?: string
  /** Quiet text under the button (session note). */
  note?: ReactNode
  /** Links under the card (the other entrance). Hidden while a wrong-portal sign-out is unresolved. */
  footer?: ReactNode
}

type FieldErrors = { username?: string; password?: string }

/**
 * The one sign-in form, used by both entrances. It holds no authorization logic of its own: it
 * calls the same `signIn` (same /auth/login, cookie, lockout and audit) and shows the outcome.
 * Which role is admitted is decided by the server's answer, never by this page or its URL.
 */
export function AuthForm({
  title,
  description,
  submitLabel,
  requireRole,
  wrongRoleMessage = 'This account cannot use this sign-in.',
  wrongRoleUnconfirmedMessage = 'This account cannot use this sign-in, and we could not confirm that the server ended its session.',
  note,
  footer,
}: AuthFormProps) {
  const { signIn, retryRevocation } = useAuth()
  const id = useId()
  const headingRef = useRef<HTMLHeadingElement>(null)
  const usernameRef = useRef<HTMLInputElement>(null)
  const passwordRef = useRef<HTMLInputElement>(null)
  const location = useLocation()
  const { key } = location
  const { reason } = readLoginState(location.state as unknown)
  const retryRef = useRef<HTMLButtonElement>(null)
  // After a redirect to a sign-in page, start at the heading (the first load is left alone).
  useEffect(() => {
    if (key !== 'default') headingRef.current?.focus()
  }, [key])

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({})
  // The server did not acknowledge ending a session this page itself just started.
  const [unconfirmed, setUnconfirmed] = useState(false)
  const [retrying, setRetrying] = useState(false)
  const [retryFailed, setRetryFailed] = useState(false)

  useEffect(() => {
    if (unconfirmed) retryRef.current?.focus()
  }, [unconfirmed])

  const retry = async () => {
    if (retrying) return
    setRetrying(true)
    const acknowledged = await retryRevocation()
    setRetrying(false)
    if (acknowledged) {
      setRetryFailed(false)
      setUnconfirmed(false)
      setError(wrongRoleMessage)
    } else {
      setRetryFailed(true)
    }
  }

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (busy) return
    const name = username.trim()
    const problems: FieldErrors = {}
    if (name === '') problems.username = 'Enter your username.'
    if (password === '') problems.password = 'Enter your password.'
    setFieldErrors(problems)
    if (problems.username || problems.password) {
      setError(null)
      ;(problems.username ? usernameRef : passwordRef).current?.focus()
      return
    }
    setBusy(true)
    setError(null)
    try {
      const options = requireRole === undefined ? undefined : { requireRole }
      await signIn(name, password, options)
      // Signed in: the page navigates away. Stay busy so the button never flashes back.
      setDone(true)
    } catch (e: unknown) {
      setPassword('')
      setShowPassword(false)
      setBusy(false)
      if (e instanceof WrongRoleError && !e.revoked) {
        // No form until this is resolved, so nobody signs in again on top of a live session.
        setRetryFailed(false)
        setError(null)
        setUnconfirmed(true)
        return
      }
      setError(e instanceof WrongRoleError ? wrongRoleMessage : loginMessage(e))
      passwordRef.current?.focus()
    }
  }

  if (unconfirmed) {
    return (
      <Card className="w-full" aria-labelledby={`${id}-title`}>
        <CardHeader
          title={title}
          titleAs="h1"
          titleId={`${id}-title`}
          titleRef={headingRef}
          titleClassName="type-display text-2xl"
          description={description}
        />
        <CardBody className="space-y-4">
          <p
            role="alert"
            className="animate-fade-in rounded-md bg-coral-soft p-3 text-coral-ink forced-colors:border"
          >
            {wrongRoleUnconfirmedMessage}
            {retryFailed ? ' It still could not be confirmed.' : ''}
          </p>
          <div className="flex flex-wrap gap-2">
            <Button ref={retryRef} loading={retrying} onClick={() => void retry()}>
              Try sign-out again
            </Button>
            <Button
              variant="secondary"
              disabled={retrying}
              onClick={() => {
                setUnconfirmed(false)
                setRetryFailed(false)
              }}
            >
              Continue without confirming
            </Button>
          </div>
          <p className="text-xs text-text-subtle">
            This device is signed out. If the server cannot be reached, the session there ends on
            its own after a period of inactivity.
          </p>
        </CardBody>
      </Card>
    )
  }

  const userErr = fieldErrors.username
  const passErr = fieldErrors.password
  const noticeId = `${id}-notice`
  const formErrId = `${id}-form-err`
  const showNotice = reason !== null && !error
  // The notice is read when the first field gets focus (a live region present at page load is
  // not reliably announced); the failure message is read when focus returns to the password.
  const userDescribedBy =
    [showNotice ? noticeId : null, userErr ? `${id}-user-err` : null].filter(Boolean).join(' ') ||
    undefined
  const passDescribedBy =
    [error ? formErrId : null, passErr ? `${id}-pass-err` : null].filter(Boolean).join(' ') ||
    undefined

  return (
    <>
      <Card className="w-full" aria-labelledby={`${id}-title`}>
        <CardHeader
          title={title}
          titleAs="h1"
          titleId={`${id}-title`}
          titleRef={headingRef}
          titleClassName="type-display text-2xl"
          description={description}
        />
        <CardBody>
          <form
            onSubmit={(e) => void submit(e)}
            noValidate
            aria-busy={busy || undefined}
            className="space-y-5"
          >
            {showNotice ? (
              <p
                id={noticeId}
                role="status"
                className="animate-fade-in rounded-md bg-accent-soft p-3 text-accent-ink forced-colors:border"
              >
                {reason === 'expired'
                  ? 'Your session has ended. Sign in again to continue.'
                  : 'You have been signed out.'}
              </p>
            ) : null}
            {error ? (
              <p
                id={formErrId}
                role="alert"
                className="animate-fade-in rounded-md bg-coral-soft p-3 text-coral-ink forced-colors:border"
              >
                {error}
              </p>
            ) : null}
            <Field label="Username" htmlFor={`${id}-user`}>
              <TextInput
                ref={usernameRef}
                id={`${id}-user`}
                name="username"
                autoComplete="username"
                autoCapitalize="none"
                spellCheck={false}
                required
                maxLength={64}
                readOnly={busy}
                className="min-h-11"
                aria-invalid={userErr ? true : undefined}
                aria-describedby={userDescribedBy}
                value={username}
                onChange={(e) => {
                  setUsername(e.target.value)
                }}
              />
              {userErr ? (
                <p id={`${id}-user-err`} className="mt-1.5 text-sm text-coral-ink">
                  {userErr}
                </p>
              ) : null}
            </Field>
            <Field label="Password" htmlFor={`${id}-pass`}>
              <div className="relative">
                <TextInput
                  ref={passwordRef}
                  id={`${id}-pass`}
                  name="password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  required
                  maxLength={128}
                  readOnly={busy}
                  aria-invalid={passErr ? true : undefined}
                  aria-describedby={passDescribedBy}
                  className="min-h-11 pr-12"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value)
                  }}
                />
                <button
                  type="button"
                  aria-label="Show password"
                  aria-pressed={showPassword}
                  onClick={() => {
                    setShowPassword((v) => !v)
                  }}
                  className="absolute inset-y-0 right-0 grid w-11 place-items-center rounded-md text-text-muted transition-colors duration-(--duration-fast) ease-standard hover:text-text"
                >
                  {showPassword ? (
                    <EyeOff className="size-4" aria-hidden="true" />
                  ) : (
                    <Eye className="size-4" aria-hidden="true" />
                  )}
                </button>
              </div>
              {passErr ? (
                <p id={`${id}-pass-err`} className="mt-1.5 text-sm text-coral-ink">
                  {passErr}
                </p>
              ) : null}
            </Field>
            <Button
              type="submit"
              size="lg"
              loading={busy}
              className="w-full"
              leadingIcon={<LogIn className="size-4" aria-hidden="true" />}
            >
              {submitLabel}
            </Button>
            {/* Persistent polite region: loading and success are spoken, not only drawn. */}
            <span aria-live="polite" className="sr-only">
              {done ? 'Signed in. Redirecting…' : busy ? 'Signing in…' : ''}
            </span>
            {note ? <p className="text-xs leading-relaxed text-text-subtle">{note}</p> : null}
          </form>
        </CardBody>
      </Card>
      {footer}
    </>
  )
}
