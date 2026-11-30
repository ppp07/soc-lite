import { useId, useState, type FormEvent } from 'react'

import { Button } from '../../components/ui/Button'
import { Field, Textarea } from '../../components/ui/Field'
import { MutationFeedback } from './MutationFeedback'
import type { UseMutationResult } from '@tanstack/react-query'

interface NoteFormProps {
  mutation: UseMutationResult<unknown, Error, string, unknown>
}

export function NoteForm({ mutation }: NoteFormProps) {
  const id = useId()
  const [text, setText] = useState('')
  const submit = (event: FormEvent) => {
    event.preventDefault()
    mutation.mutate(text, {
      onSuccess: () => {
        setText('')
      },
    })
  }
  return (
    <form onSubmit={submit}>
      <Field label="Add a note" htmlFor={id} hint="Visible to everyone who can open this record.">
        <Textarea
          id={id}
          rows={3}
          maxLength={4000}
          required
          value={text}
          onChange={(e) => {
            setText(e.target.value)
          }}
        />
      </Field>
      <Button
        type="submit"
        size="sm"
        className="mt-2"
        loading={mutation.isPending}
        disabled={text.trim() === ''}
      >
        Add note
      </Button>
      <MutationFeedback mutation={mutation} success="Note added." />
    </form>
  )
}
