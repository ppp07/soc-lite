import { useId, useState, type FormEvent } from 'react'

import { describeError } from '../../api/errors'
import { roleSchema, type Role } from '../../api/schemas/workflow'
import { createUser } from '../../api/users'
import { Button } from '../../components/ui/Button'
import { Field, Select, TextInput } from '../../components/ui/Field'
import { useModalDialog } from '../../components/useModalDialog'
import { useQueryClient } from '@tanstack/react-query'
import { queryKeys } from '../../api/queryKeys'
import { ROLE_HELP, ROLE_LABEL } from './labels'

const USERNAME = /^[a-z0-9._-]{3,32}$/
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const MAX_PASSWORD = 128

/**
 * The password is typed into this form's state, sent once, and dropped. It goes through a plain
 * function rather than a React Query mutation, because a mutation keeps its variables in the
 * mutation cache; it is never put in a URL, storage or a message. The server's password policy
 * decides what is acceptable and its message is shown as is.
 */
export function UserCreateDialog({ onClose }: { onClose: () => void }) {
  const ref = useModalDialog(onClose)
  const id = useId()
  const client = useQueryClient()
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState<Role>('viewer')
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<unknown>(null)

  const userProblem = USERNAME.test(username)
    ? null
    : '3 to 32 lower-case letters, digits, dot, underscore or hyphen.'
  const emailProblem = EMAIL.test(email.trim()) ? null : 'Enter an email address.'
  const passwordProblem =
    password.length === 0
      ? 'Enter a password.'
      : password.length > MAX_PASSWORD
        ? `At most ${MAX_PASSWORD} characters.`
        : null
  const invalid = userProblem !== null || emailProblem !== null || passwordProblem !== null

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (invalid) {
      setShow(true)
      return
    }
    setBusy(true)
    setFailure(null)
    try {
      await createUser({ username, email: email.trim().toLowerCase(), password, role })
      setPassword('')
      await client.invalidateQueries({ queryKey: queryKeys.users.all() })
      onClose()
    } catch (error) {
      setFailure(error)
      setBusy(false)
    }
  }
  const error = failure === null ? null : describeError(failure)

  return (
    <dialog
      ref={ref}
      aria-labelledby={`${id}-title`}
      className="m-auto w-full max-w-xl rounded-lg border border-border bg-surface p-0 text-text shadow-lg backdrop:bg-overlay"
    >
      <form
        onSubmit={(e) => {
          void submit(e)
        }}
        noValidate
        autoComplete="off"
        className="space-y-4 p-card"
      >
        <h2 id={`${id}-title`} className="text-lg">
          New user
        </h2>
        <Field
          label="Username"
          htmlFor={`${id}-username`}
          hint="Lower-case; cannot be changed later."
        >
          <TextInput
            id={`${id}-username`}
            value={username}
            onChange={(e) => {
              setUsername(e.target.value.trim().toLowerCase())
            }}
            maxLength={32}
            autoComplete="off"
            spellCheck={false}
            aria-invalid={show && userProblem ? true : undefined}
          />
          {show && userProblem ? (
            <p className="mt-1 text-sm text-coral-ink">{userProblem}</p>
          ) : null}
        </Field>
        <Field label="Email" htmlFor={`${id}-email`}>
          <TextInput
            id={`${id}-email`}
            type="email"
            value={email}
            onChange={(e) => {
              setEmail(e.target.value)
            }}
            autoComplete="off"
            aria-invalid={show && emailProblem ? true : undefined}
          />
          {show && emailProblem ? (
            <p className="mt-1 text-sm text-coral-ink">{emailProblem}</p>
          ) : null}
        </Field>
        <Field
          label="Initial password"
          htmlFor={`${id}-password`}
          hint="Share it with the user securely. The server enforces its password policy and says what is wrong."
        >
          <TextInput
            id={`${id}-password`}
            type="password"
            value={password}
            onChange={(e) => {
              setPassword(e.target.value)
            }}
            autoComplete="new-password"
            aria-invalid={show && passwordProblem ? true : undefined}
          />
          {show && passwordProblem ? (
            <p className="mt-1 text-sm text-coral-ink">{passwordProblem}</p>
          ) : null}
        </Field>
        <Field label="Role" htmlFor={`${id}-role`} hint={ROLE_HELP[role]}>
          <Select
            id={`${id}-role`}
            value={role}
            onChange={(e) => {
              setRole(roleSchema.parse(e.target.value))
            }}
          >
            {roleSchema.options.map((r) => (
              <option key={r} value={r}>
                {ROLE_LABEL[r]}
              </option>
            ))}
          </Select>
        </Field>
        {error ? (
          <p role="alert" className="rounded-md bg-coral-soft p-3 text-sm text-coral-ink">
            <strong>Not created.</strong> {error.title}. {error.message}
          </p>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button type="submit" loading={busy}>
            Create user
          </Button>
        </div>
      </form>
    </dialog>
  )
}
