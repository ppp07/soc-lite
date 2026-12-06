import { useId, useState, type FormEvent } from 'react'

import { describeError } from '../../api/errors'
import { SOURCE_KINDS } from '../../api/schemas/sources'
import { useModalDialog } from '../../components/useModalDialog'
import { Button } from '../../components/ui/Button'
import { Field, Select, TextInput } from '../../components/ui/Field'
import { KIND_LABEL } from './labels'
import { useCreateSource } from './queries'
import { appsProblem, MAX_DESCRIPTION, parseApps, SOURCE_NAME } from './validation'

export function SourceCreateDialog({
  onClose,
  onCreated,
}: {
  onClose: () => void
  onCreated: (id: string) => void
}) {
  const ref = useModalDialog(onClose)
  const id = useId()
  const create = useCreateSource()
  const [name, setName] = useState('')
  const [kind, setKind] = useState<(typeof SOURCE_KINDS)[number]>('generic_http')
  const [description, setDescription] = useState('')
  const [apps, setApps] = useState('')
  const [show, setShow] = useState(false)

  const nameProblem = SOURCE_NAME.test(name)
    ? null
    : 'Use 2 to 63 lower-case letters, digits, dot, underscore or hyphen, starting with a letter or digit.'
  const descProblem =
    description.trim().length > MAX_DESCRIPTION ? `At most ${MAX_DESCRIPTION} characters.` : null
  const appProblem = appsProblem(apps)
  const invalid = nameProblem !== null || descProblem !== null || appProblem !== null

  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (invalid) {
      setShow(true)
      return
    }
    create.mutate(
      { name, kind, description: description.trim(), allowed_apps: parseApps(apps).apps },
      {
        onSuccess: (source) => {
          onCreated(source.id)
        },
      },
    )
  }
  const error = create.isError ? describeError(create.error) : null

  return (
    <dialog
      ref={ref}
      aria-labelledby={`${id}-title`}
      className="m-auto w-full max-w-xl rounded-lg border border-border bg-surface p-0 text-text shadow-lg backdrop:bg-overlay"
    >
      <form onSubmit={submit} noValidate className="space-y-4 p-card">
        <h2 id={`${id}-title`} className="text-lg">
          New source
        </h2>
        <p className="text-sm text-text-muted">
          A source is the identity of something that sends events. Creating one does not issue a
          key; do that from the source once it exists.
        </p>
        <Field label="Name" htmlFor={`${id}-name`} hint="Cannot be changed later.">
          <TextInput
            id={`${id}-name`}
            value={name}
            onChange={(e) => {
              setName(e.target.value.trim().toLowerCase())
            }}
            maxLength={63}
            autoComplete="off"
            spellCheck={false}
            aria-invalid={show && nameProblem ? true : undefined}
          />
          {show && nameProblem ? (
            <p className="mt-1 text-sm text-coral-ink">{nameProblem}</p>
          ) : null}
        </Field>
        <Field
          label="Type"
          htmlFor={`${id}-kind`}
          hint="A label only; it does not change how events are accepted."
        >
          <Select
            id={`${id}-kind`}
            value={kind}
            onChange={(e) => {
              setKind(e.target.value as typeof kind)
            }}
          >
            {SOURCE_KINDS.map((k) => (
              <option key={k} value={k}>
                {KIND_LABEL[k]}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Description" htmlFor={`${id}-description`}>
          <TextInput
            id={`${id}-description`}
            value={description}
            onChange={(e) => {
              setDescription(e.target.value)
            }}
            autoComplete="off"
          />
          {show && descProblem ? (
            <p className="mt-1 text-sm text-coral-ink">{descProblem}</p>
          ) : null}
        </Field>
        <Field
          label="Allowed applications"
          htmlFor={`${id}-apps`}
          hint="Separate with commas or spaces. Leave empty to accept any application. A source that ships nginx logs needs nginx here, or the server rejects its events."
        >
          <TextInput
            id={`${id}-apps`}
            value={apps}
            onChange={(e) => {
              setApps(e.target.value)
            }}
            placeholder="nginx, sshd"
            autoComplete="off"
            spellCheck={false}
            aria-invalid={show && appProblem ? true : undefined}
          />
          {show && appProblem ? <p className="mt-1 text-sm text-coral-ink">{appProblem}</p> : null}
        </Field>
        {error ? (
          <p role="alert" className="rounded-md bg-coral-soft p-3 text-sm text-coral-ink">
            <strong>Not created.</strong> {error.title}. {error.message}
          </p>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={onClose} disabled={create.isPending}>
            Cancel
          </Button>
          <Button type="submit" loading={create.isPending}>
            Create source
          </Button>
        </div>
      </form>
    </dialog>
  )
}
