import { useId, useState } from 'react'
import { Link } from 'react-router'

import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { Field, Select, Textarea } from '../../components/ui/Field'
import { formatUtcDateTime } from '../../lib/format'
import { ROUTES } from '../../routes'
import { useAuth } from '../auth/useAuth'
import { MutationFeedback } from '../workflow/MutationFeedback'
import { ExecutionList } from './ExecutionList'
import { SimulatedBadge } from './SimulationNotice'
import { ExecutionStatusBadge } from './StatusBadges'
import { useExecutions, useLaunch, usePlaybooks } from './queries'

const OPEN = new Set(['open', 'investigating', 'contained'])

/** Response history for one incident, and (for analysts) a way to request a simulated run. */
export function IncidentResponseCard({
  incidentId,
  incidentStatus,
}: {
  incidentId: string
  incidentStatus: string
}) {
  const { canWrite } = useAuth()
  const history = useExecutions({ incidentId, status: [], limit: 10 })
  const titleId = useId()
  return (
    <Card aria-labelledby={titleId}>
      <CardHeader
        title="Simulated response"
        titleId={titleId}
        description="Playbook runs for this incident. Nothing here changes anything outside SOC-Lite."
        actions={<SimulatedBadge />}
      />
      <CardBody className="space-y-4">
        {canWrite && OPEN.has(incidentStatus) ? <LaunchForm incidentId={incidentId} /> : null}
        <ExecutionList
          query={history}
          showIncident={false}
          caption="Simulated playbook runs for this incident"
          empty={{
            title: 'No simulated response yet',
            message: canWrite
              ? 'Pick a playbook above to request one.'
              : 'An analyst can request a simulated playbook run.',
          }}
        />
        <p className="text-xs text-text-subtle">
          Latest first.{' '}
          <Link
            to={ROUTES.response.path}
            className="text-accent-ink underline-offset-2 hover:underline"
          >
            All response activity
          </Link>
        </p>
      </CardBody>
    </Card>
  )
}

function LaunchForm({ incidentId }: { incidentId: string }) {
  const id = useId()
  const playbooks = usePlaybooks({ applicableTo: incidentId, enabled: true })
  const launch = useLaunch(incidentId)
  const [choice, setChoice] = useState('')
  const [note, setNote] = useState('')
  const items = playbooks.data?.items ?? []
  if (playbooks.isPending)
    return (
      <p role="status" className="text-sm text-text-muted">
        Loading playbooks…
      </p>
    )
  if (playbooks.isError) {
    return (
      <div role="alert" className="rounded-md bg-coral-soft p-3 text-sm text-coral-ink">
        Could not load playbooks.{' '}
        <Button
          variant="ghost"
          size="sm"
          onClick={() => {
            void playbooks.refetch()
          }}
        >
          Try again
        </Button>
      </div>
    )
  }
  if (items.length === 0) {
    return <p className="text-sm text-text-muted">No enabled playbook applies to this incident.</p>
  }
  const selected = items.find((p) => p.id === choice)
  return (
    <form
      className="space-y-3 rounded-md bg-surface-sunken p-4"
      onSubmit={(e) => {
        e.preventDefault()
        launch.mutate(
          { playbookId: choice, ...(note ? { note } : {}) },
          {
            onSuccess: () => {
              setChoice('')
              setNote('')
            },
          },
        )
      }}
    >
      <Field label="Playbook" htmlFor={id}>
        <Select
          id={id}
          value={choice}
          onChange={(e) => {
            setChoice(e.target.value)
          }}
        >
          <option value="">Choose a playbook…</option>
          {items.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </Select>
      </Field>
      {selected ? (
        <p className="text-sm text-text-muted">
          {selected.steps.length} simulated step(s).{' '}
          {selected.requires_approval
            ? 'An administrator must approve it before it can run.'
            : 'No approval is needed.'}
        </p>
      ) : null}
      <Field label="Reason (optional)" htmlFor={`${id}-note`}>
        <Textarea
          id={`${id}-note`}
          rows={2}
          maxLength={500}
          value={note}
          onChange={(e) => {
            setNote(e.target.value)
          }}
        />
      </Field>
      <Button type="submit" size="sm" disabled={!choice} loading={launch.isPending}>
        Request simulated run
      </Button>
      <MutationFeedback mutation={launch} success="Requested. See the list below." />
      {launch.isSuccess ? (
        <p className="text-sm">
          <ExecutionStatusBadge status={launch.data.status} />{' '}
          <Link
            to={`${ROUTES.response.path}/executions/${launch.data.id}`}
            className="text-accent-ink underline-offset-2 hover:underline"
          >
            Open {launch.data.reference}
          </Link>{' '}
          <span className="text-text-subtle">{formatUtcDateTime(launch.data.requested_at)}</span>
        </p>
      ) : null}
    </form>
  )
}
