import { useId, useState, type FormEvent } from 'react'

import type { IncidentDetail, Priority, ResolutionType } from '../../api/schemas/workflow'
import { Button } from '../../components/ui/Button'
import { Field, Select, Textarea } from '../../components/ui/Field'
import { STATUS_LABEL, type IncidentStatus } from '../../components/ui/status'
import { useAuth } from '../auth/useAuth'
import { AssigneeControl } from '../workflow/AssigneeControl'
import { MutationFeedback } from '../workflow/MutationFeedback'
import { NoteForm } from '../workflow/NoteForm'
import { INCIDENT_NEXT, PRIORITIES, PRIORITY_LABEL, RESOLUTION_TYPE_LABEL } from '../workflow/meta'
import { useIncidentActions } from './queries'

export function IncidentActions({ incident }: { incident: IncidentDetail }) {
  const actions = useIncidentActions(incident.id)
  const closed = incident.status === 'closed'
  return (
    <div className="space-y-6">
      <AssigneeControl
        current={incident.assignee ?? null}
        disabled={closed}
        mutation={actions.assign}
      />
      <StatusForm incident={incident} mutation={actions.setStatus} />
      {/* Result lives here, not in the form: the form changes shape when the status does. */}
      <MutationFeedback mutation={actions.setStatus} success="Status updated." />
      {closed ? null : <PriorityForm incident={incident} mutation={actions.update} />}
      {closed ? null : <NoteForm mutation={actions.addNote} />}
    </div>
  )
}

function PriorityForm({
  incident,
  mutation,
}: {
  incident: IncidentDetail
  mutation: ReturnType<typeof useIncidentActions>['update']
}) {
  const id = useId()
  const [choice, setChoice] = useState<Priority>(incident.priority)
  return (
    <div>
      <Field label="Priority" htmlFor={id}>
        <Select
          id={id}
          value={choice}
          onChange={(e) => {
            setChoice(e.target.value as Priority)
          }}
        >
          {PRIORITIES.map((p) => (
            <option key={p} value={p}>
              {PRIORITY_LABEL[p]}
            </option>
          ))}
        </Select>
      </Field>
      <Button
        size="sm"
        className="mt-2"
        disabled={choice === incident.priority}
        loading={mutation.isPending}
        onClick={() => {
          mutation.mutate({ priority: choice })
        }}
      >
        Change priority
      </Button>
      <MutationFeedback mutation={mutation} success="Priority updated." />
    </div>
  )
}

function StatusForm({
  incident,
  mutation,
}: {
  incident: IncidentDetail
  mutation: ReturnType<typeof useIncidentActions>['setStatus']
}) {
  const id = useId()
  const { isAdmin } = useAuth()
  const [target, setTarget] = useState<IncidentStatus | ''>('')
  const [type, setType] = useState<ResolutionType | ''>('')
  const [summary, setSummary] = useState('')
  const [rootCause, setRootCause] = useState('')
  const [note, setNote] = useState('')

  if (incident.status === 'closed' && !isAdmin) {
    return (
      <p className="text-sm text-text-muted">
        This incident is closed. Only an admin can reopen it.
      </p>
    )
  }
  const options = INCIDENT_NEXT[incident.status]
  const resolving = target === 'resolved'
  const closing = target === 'closed'
  const reopening =
    target === 'investigating' && (incident.status === 'resolved' || incident.status === 'closed')
  const noteRequired = closing || reopening
  const ready =
    target !== '' &&
    (!resolving || (type !== '' && summary.trim().length >= 10)) &&
    (!noteRequired || note.trim() !== '')

  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (target === '' || !ready) return
    mutation.mutate(
      {
        status: target,
        // Only send a note whose field is on screen.
        ...((noteRequired || resolving) && note.trim() ? { note: note.trim() } : {}),
        ...(resolving && type !== ''
          ? {
              resolution: {
                type,
                summary: summary.trim(),
                ...(rootCause.trim() ? { root_cause: rootCause.trim() } : {}),
              },
            }
          : {}),
      },
      {
        onSuccess: () => {
          setTarget('')
          setType('')
          setSummary('')
          setRootCause('')
          setNote('')
        },
      },
    )
  }

  return (
    <form onSubmit={submit} className="space-y-3">
      <Field label="Change status" htmlFor={`${id}-status`}>
        <Select
          id={`${id}-status`}
          value={target}
          onChange={(e) => {
            // A different target starts a fresh form: no hidden note or resolution carries over.
            setTarget(e.target.value as IncidentStatus | '')
            setType('')
            setSummary('')
            setRootCause('')
            setNote('')
          }}
        >
          <option value="">Choose a new status…</option>
          {options.map((s) => (
            <option key={s} value={s}>
              {STATUS_LABEL[s]}
            </option>
          ))}
        </Select>
      </Field>
      {resolving ? (
        <>
          <Field label="Resolution type" htmlFor={`${id}-type`}>
            <Select
              id={`${id}-type`}
              required
              value={type}
              onChange={(e) => {
                setType(e.target.value as ResolutionType | '')
              }}
            >
              <option value="">Choose a type…</option>
              {(Object.keys(RESOLUTION_TYPE_LABEL) as ResolutionType[]).map((t) => (
                <option key={t} value={t}>
                  {RESOLUTION_TYPE_LABEL[t]}
                </option>
              ))}
            </Select>
          </Field>
          <Field
            label="What happened and what was done"
            htmlFor={`${id}-summary`}
            hint="At least 10 characters. Required to resolve."
          >
            <Textarea
              id={`${id}-summary`}
              rows={3}
              required
              minLength={10}
              maxLength={4000}
              value={summary}
              onChange={(e) => {
                setSummary(e.target.value)
              }}
            />
          </Field>
          <Field label="Root cause (optional)" htmlFor={`${id}-cause`}>
            <Textarea
              id={`${id}-cause`}
              rows={2}
              maxLength={2000}
              value={rootCause}
              onChange={(e) => {
                setRootCause(e.target.value)
              }}
            />
          </Field>
        </>
      ) : null}
      {noteRequired || resolving ? (
        <Field
          label={
            closing
              ? 'Closure note (required)'
              : reopening
                ? 'Reason (required)'
                : 'Note (optional)'
          }
          htmlFor={`${id}-note`}
        >
          <Textarea
            id={`${id}-note`}
            rows={2}
            maxLength={2000}
            required={noteRequired}
            value={note}
            onChange={(e) => {
              setNote(e.target.value)
            }}
          />
        </Field>
      ) : null}
      <Button type="submit" size="sm" loading={mutation.isPending} disabled={!ready}>
        {closing
          ? 'Close incident'
          : resolving
            ? 'Resolve incident'
            : reopening
              ? 'Reopen'
              : 'Update status'}
      </Button>
    </form>
  )
}
