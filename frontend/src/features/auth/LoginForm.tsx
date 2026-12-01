import { LogIn } from 'lucide-react'
import { useEffect, useId, useRef, useState, type FormEvent } from 'react'
import { useLocation } from 'react-router'

import { describeError, isApiError } from '../../api/errors'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { Field, TextInput } from '../../components/ui/Field'
import { useAuth } from './useAuth'

function loginMessage(error: unknown): string {
  if (isApiError(error) && error.status === 401) return 'Incorrect username or password.'
  if (isApiError(error) && error.status === 429)
    return 'Too many sign-in attempts. Wait a minute and try again.'
  return describeError(error).message
}

export function LoginForm() {
  const { signIn } = useAuth()
  const id = useId()
  const headingRef = useRef<HTMLHeadingElement>(null)
  const { key } = useLocation()
  // After a redirect to /login, start at the heading (the first load is left alone, as elsewhere).
  useEffect(() => {
    if (key !== 'default') headingRef.current?.focus()
  }, [key])
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = (event: FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setError(null)
    signIn(username.trim(), password)
      .catch((e: unknown) => {
        setError(loginMessage(e))
        setPassword('')
      })
      .finally(() => {
        setBusy(false)
      })
  }

  return (
    <Card className="w-full max-w-md" aria-labelledby={`${id}-title`}>
      <CardHeader
        title="Sign in"
        titleAs="h1"
        titleId={`${id}-title`}
        titleRef={headingRef}
        description="SOC-Lite is for signed-in analysts. Use the account an administrator created for you."
      />
      <CardBody>
        <form onSubmit={submit} className="space-y-4">
          <Field label="Username" htmlFor={`${id}-user`}>
            <TextInput
              id={`${id}-user`}
              name="username"
              autoComplete="username"
              required
              maxLength={64}
              value={username}
              onChange={(e) => {
                setUsername(e.target.value)
              }}
            />
          </Field>
          <Field label="Password" htmlFor={`${id}-pass`}>
            <TextInput
              id={`${id}-pass`}
              name="password"
              type="password"
              autoComplete="current-password"
              required
              maxLength={128}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value)
              }}
            />
          </Field>
          {error ? (
            <p role="alert" className="rounded-md bg-coral-soft p-3 text-coral-ink">
              {error}
            </p>
          ) : null}
          <Button
            type="submit"
            loading={busy}
            leadingIcon={<LogIn className="size-4" aria-hidden="true" />}
          >
            Sign in
          </Button>
          <p className="text-xs text-text-subtle">
            Your session lasts until you reload or sign out. There is no “remember me”.
          </p>
        </form>
      </CardBody>
    </Card>
  )
}
