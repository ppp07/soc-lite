import { Eye } from 'lucide-react'
import { useId, useState, type FormEvent } from 'react'

import type { AlertDetail, AlertResolutionReason } from '../../api/schemas/workflow'
import { Button } from '../../components/ui/Button'
import { Field, Select, Textarea } from '../../components/ui/Field'
import { STATUS_LABEL, type AlertStatus } from '../../components/ui/status'
import { AssigneeControl } from '../workflow/AssigneeControl'
import { MutationFeedback } from '../workflow/MutationFeedback'
import { NoteForm } from '../workflow/NoteForm'
import { ALERT_NEXT, RESOLUTION_REASON_LABEL } from '../workflow/meta'
import { useAlertActions } from './queries'

const CLOSING: readonly AlertStatus[] = ['resolved', 'false_positive']

export function AlertActions({ alert }: { alert: AlertDetail }) {
  const actions = useAlertActions(alert.id)
  const closed = CLOSING.includes(alert.status)
  return (
    <div className="space-y-6">
      {alert.status === 'new' ? (
        <div>
          <Button
            loading={actions.acknowledge.isPending}
            onClick={() => {
              actions.acknowledge.mutate()
            }}
            leadingIcon={<Eye className="size-4" aria-hidden="true" />}
          >
            Acknowledge
          </Button>
        </div>
      ) : null}

      <AssigneeControl
        current={alert.assignee ?? null}
        disabled={closed}
        mutation={actions.assign}
      />

      {closed ? (
        <ReopenForm mutation={actions.reopen} />
      ) : (
        <StatusForm alert={alert} mutation={actions.setStatus} />
      )}

      {/* Results live here, not in the forms: a form unmounts when the status changes. */}
      <div>
        <MutationFeedback mutation={actions.acknowledge} success="Alert acknowledged." />
        <MutationFeedback mutation={actions.setStatus} success="Status updated." />
        <MutationFeedback mutation={actions.reopen} success="Alert reopened." />
      </div>

      <NoteForm mutation={actions.addNote} />
    </div>
  )
}

function StatusForm({
  alert,
  mutation,
}: {
  alert: AlertDetail
  mutation: ReturnType<typeof useAlertActions>['setStatus']
}) {
  const id = useId()
  const options = ALERT_NEXT[alert.status].filter((s) => s !== 'acknowledged')
  const [target, setTarget] = useState<AlertStatus | ''>('')
  const [reason, setReason] = useState<AlertResolutionReason | ''>('')
  const [note, setNote] = useState('')
  const closing = target !== '' && CLOSING.includes(target)
  const needsNote = reason === 'other'

  if (options.length === 0) return null

  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (target === '') return
    mutation.mutate(
      {
        status: target,
        ...(closing && reason !== '' ? { resolution: reason } : {}),
        // The note field exists only when closing; never send text the user cannot see.
        ...(closing && note.trim() ? { note: note.trim() } : {}),
      },
      {
        onSuccess: () => {
          setTarget('')
          setReason('')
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
            // A different target starts a fresh form: no hidden reason or note carries over.
            setTarget(e.target.value as AlertStatus | '')
            setReason('')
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
      {closing ? (
        <>
          <Field label="Resolution reason" htmlFor={`${id}-reason`}>
            <Select
              id={`${id}-reason`}
              required
              value={reason}
              onChange={(e) => {
                setReason(e.target.value as AlertResolutionReason | '')
              }}
            >
              <option value="">Choose a reason…</option>
              {(Object.keys(RESOLUTION_REASON_LABEL) as AlertResolutionReason[]).map((r) => (
                <option key={r} value={r}>
                  {RESOLUTION_REASON_LABEL[r]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label={needsNote ? 'Note (required)' : 'Note (optional)'} htmlFor={`${id}-note`}>
            <Textarea
              id={`${id}-note`}
              rows={2}
              maxLength={2000}
              required={needsNote}
              value={note}
              onChange={(e) => {
                setNote(e.target.value)
              }}
            />
          </Field>
        </>
      ) : null}
      <Button
        type="submit"
        size="sm"
        loading={mutation.isPending}
        disabled={target === '' || (closing && (reason === '' || (needsNote && !note.trim())))}
      >
        {closing ? 'Close alert' : 'Update status'}
      </Button>
    </form>
  )
}

function ReopenForm({ mutation }: { mutation: ReturnType<typeof useAlertActions>['reopen'] }) {
  const id = useId()
  const [reason, setReason] = useState('')
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        mutation.mutate(reason.trim())
      }}
    >
      <Field
        label="Reopen this alert"
        htmlFor={id}
        hint="Say why. The earlier resolution stays in the history."
      >
        <Textarea
          id={id}
          rows={2}
          maxLength={2000}
          required
          value={reason}
          onChange={(e) => {
            setReason(e.target.value)
          }}
        />
      </Field>
      <Button
        type="submit"
        size="sm"
        variant="secondary"
        className="mt-2"
        loading={mutation.isPending}
        disabled={reason.trim() === ''}
      >
        Reopen alert
      </Button>
    </form>
  )
}
