import { useId, useState } from 'react'
import type { UseMutationResult } from '@tanstack/react-query'

import { Button } from '../../components/ui/Button'
import { Field, Select } from '../../components/ui/Field'
import { MutationFeedback } from './MutationFeedback'
import { useAssignableUsers } from './queries'

interface AssigneeControlProps {
  /** Current assignee, or null. */
  current: { id: string; username: string } | null
  disabled?: boolean
  mutation: UseMutationResult<unknown, Error, string | null, unknown>
}

export function AssigneeControl({ current, disabled = false, mutation }: AssigneeControlProps) {
  const id = useId()
  const users = useAssignableUsers()
  const [choice, setChoice] = useState<string | null>(null)
  const currentId = current?.id ?? null
  const value = choice ?? currentId ?? ''
  const items = users.data?.items ?? []
  // The owner may no longer be assignable (deactivated, demoted) or the list may still be
  // loading: still show who it is, rather than a blank or a different person.
  const showCurrent = current !== null && !items.some((u) => u.id === current.id)
  return (
    <div>
      <Field label="Assignee" htmlFor={id}>
        <Select
          id={id}
          value={value}
          disabled={disabled || users.isPending}
          onChange={(e) => {
            setChoice(e.target.value)
          }}
        >
          <option value="">Unassigned</option>
          {showCurrent ? (
            <option value={current.id}>
              {users.isPending ? current.username : `${current.username} (no longer assignable)`}
            </option>
          ) : null}
          {items.map((u) => (
            <option key={u.id} value={u.id}>
              {u.username} ({u.role})
            </option>
          ))}
        </Select>
      </Field>
      {users.isError ? (
        <p role="alert" className="mt-1 text-sm text-coral-ink">
          Could not load the list of analysts.
        </p>
      ) : null}
      <Button
        size="sm"
        className="mt-2"
        disabled={disabled || value === (currentId ?? '')}
        loading={mutation.isPending}
        onClick={() => {
          mutation.mutate(value === '' ? null : value, {
            onSuccess: () => {
              setChoice(null)
            },
          })
        }}
      >
        {value === '' ? 'Unassign' : 'Assign'}
      </Button>
      <MutationFeedback mutation={mutation} success="Assignment updated." />
    </div>
  )
}
