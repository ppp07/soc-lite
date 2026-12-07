import { ArrowLeft } from 'lucide-react'
import { useId, useState, type FormEvent } from 'react'
import { Link, useParams } from 'react-router'

import { describeError } from '../../api/errors'
import type { ExecutionDetail, ExecutionStep } from '../../api/schemas/response'
import { PageHeader } from '../../components/PageHeader'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { ErrorState } from '../../components/ui/ErrorState'
import { Field, Textarea } from '../../components/ui/Field'
import { Skeleton } from '../../components/ui/Skeleton'
import { formatUtcLongDateTime } from '../../lib/format'
import { ROUTES } from '../../routes'
import { useAuth } from '../auth/useAuth'
import { MutationFeedback } from '../workflow/MutationFeedback'
import { IMPACTFUL, describeReason } from './meta'
import { SimulatedBadge, SimulationBanner } from './SimulationNotice'
import { ExecutionStatusBadge, StepStatusBadge } from './StatusBadges'
import { useExecution, useExecutionActions } from './queries'

export default function ExecutionDetailPage() {
  const { executionId = '' } = useParams()
  return (
    <>
      <PageHeader title="Execution details" />
      <Link
        to={ROUTES.response.path}
        className="-mt-4 mb-section inline-flex items-center gap-1.5 text-sm text-accent-ink underline-offset-2 hover:underline"
      >
        <ArrowLeft className="size-4" aria-hidden="true" />
        All executions
      </Link>
      <SimulationBanner />
      <ExecutionView id={executionId} />
    </>
  )
}

function ExecutionView({ id }: { id: string }) {
  const query = useExecution(id)
  if (query.isPending) {
    return (
      <div role="status">
        <span className="sr-only">Loading execution…</span>
        <Skeleton className="h-48 w-full" />
      </div>
    )
  }
  if (query.data === undefined) {
    const info = describeError(query.error)
    return (
      <ErrorState
        title={info.title}
        message={info.message}
        requestId={info.requestId}
        retrying={query.isFetching}
        onRetry={() => {
          void query.refetch()
        }}
      />
    )
  }
  return <ExecutionBody execution={query.data} />
}

function ExecutionBody({ execution: e }: { execution: ExecutionDetail }) {
  const { user, canWrite, isAdmin } = useAuth()
  const actions = useExecutionActions()
  const mine = user?.id === e.requested_by.id
  const active = ['pending_approval', 'approved', 'running'].includes(e.status)
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-section lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <div className="space-y-section">
        <Card aria-labelledby="exec-title">
          <CardHeader
            title={e.reference}
            titleId="exec-title"
            description={`${e.playbook.name} (version ${e.playbook.version})`}
            actions={<SimulatedBadge />}
          />
          <CardBody className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <ExecutionStatusBadge status={e.status} />
              {e.cancel_requested && e.status === 'running' ? (
                <span className="text-sm text-text-muted">Stopping before the next step…</span>
              ) : null}
            </div>
            <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
              <Item label="Incident">
                <Link
                  to={`${ROUTES.incidents.path}/${e.incident.id}`}
                  className="text-accent-ink underline-offset-2 hover:underline"
                >
                  {e.incident.reference}
                </Link>
              </Item>
              <Item label="Requested by">{e.requested_by.username}</Item>
              <Item label="Requested">
                <time dateTime={e.requested_at}>{formatUtcLongDateTime(e.requested_at)} UTC</time>
              </Item>
              <Item label="Approval">
                {!e.approval.required
                  ? 'Not required by this playbook'
                  : e.approval.decision
                    ? `${e.approval.decision === 'approved' ? 'Approved' : 'Rejected'} by ${e.approval.decided_by?.username ?? 'unknown'}`
                    : 'Waiting for an administrator'}
              </Item>
              {e.started_at ? (
                <Item label="Started">
                  <time dateTime={e.started_at}>{formatUtcLongDateTime(e.started_at)} UTC</time>
                </Item>
              ) : null}
              {e.finished_at ? (
                <Item label="Finished">
                  <time dateTime={e.finished_at}>{formatUtcLongDateTime(e.finished_at)} UTC</time>
                </Item>
              ) : null}
              <Item label="Definition">
                <code className="text-xs" title={e.playbook.definition_hash}>
                  {e.playbook.definition_hash.slice(0, 12)}
                </code>{' '}
                <span className="text-text-subtle">(frozen when requested)</span>
              </Item>
            </dl>
            {e.note ? (
              <p className="rounded-md bg-surface-sunken p-3 text-sm whitespace-pre-wrap">
                {e.note}
              </p>
            ) : null}
            {e.approval.note ? (
              <p className="rounded-md bg-surface-sunken p-3 text-sm whitespace-pre-wrap">
                <span className="font-medium">Decision note:</span> {e.approval.note}
              </p>
            ) : null}
          </CardBody>
        </Card>

        <Card aria-labelledby="steps-title">
          <CardHeader
            title="Steps"
            titleId="steps-title"
            description={`${e.summary.completed} of ${e.summary.total} completed${
              e.summary.failed ? `, ${e.summary.failed} failed` : ''
            }${e.summary.skipped ? `, ${e.summary.skipped} skipped` : ''}`}
          />
          <CardBody>
            <ol aria-label="Execution steps" className="space-y-4">
              {e.steps.map((s, i) => (
                <StepItem key={s.id} step={s} index={i + 1} />
              ))}
            </ol>
          </CardBody>
        </Card>
      </div>

      <div className="space-y-section">
        <Card aria-labelledby="decide-title">
          <CardHeader title="Decision" titleId="decide-title" />
          <CardBody className="space-y-4">
            {e.status === 'pending_approval' ? (
              isAdmin ? (
                <ApprovalForm execution={e} mine={mine} actions={actions} />
              ) : (
                <p className="text-text-muted">
                  This run is waiting for an administrator to approve or reject it.
                </p>
              )
            ) : null}
            {e.status === 'approved' && canWrite ? (
              <div>
                <p className="mb-2 text-sm text-text-muted">
                  Approved. Running it records simulated results for each step.
                </p>
                <Button
                  loading={actions.run.isPending}
                  onClick={() => {
                    actions.run.mutate({ id: e.id })
                  }}
                >
                  Run simulation
                </Button>
              </div>
            ) : null}
            {active && (mine || isAdmin) ? (
              <div>
                <Button
                  variant="secondary"
                  loading={actions.cancel.isPending}
                  disabled={e.cancel_requested}
                  onClick={() => {
                    actions.cancel.mutate({ id: e.id })
                  }}
                >
                  {e.status === 'running' ? 'Stop after current step' : 'Cancel this run'}
                </Button>
              </div>
            ) : null}
            {!active ? (
              <p className="text-text-muted">This run is final. Nothing more can be done to it.</p>
            ) : null}
            {/* Results live here, not beside the buttons: the buttons vanish once the status moves. */}
            <MutationFeedback mutation={actions.approve} success="Approved." />
            <MutationFeedback mutation={actions.reject} success="Rejected." />
            <MutationFeedback mutation={actions.run} success="Simulation finished." />
            <MutationFeedback mutation={actions.cancel} success="Cancellation recorded." />
          </CardBody>
        </Card>
      </div>
    </div>
  )
}

function ApprovalForm({
  execution,
  mine,
  actions,
}: {
  execution: ExecutionDetail
  mine: boolean
  actions: ReturnType<typeof useExecutionActions>
}) {
  const id = useId()
  const [note, setNote] = useState('')
  const reject = (event: FormEvent) => {
    event.preventDefault()
    actions.reject.mutate({ id: execution.id, note })
  }
  return (
    <div className="space-y-4">
      {mine ? (
        <p className="rounded-md bg-surface-sunken p-3 text-sm text-text-muted">
          You requested this run. A different administrator should approve it; the server refuses
          self-approval unless it was explicitly enabled.
        </p>
      ) : null}
      <form onSubmit={reject} className="space-y-3">
        <Field
          label="Decision note"
          htmlFor={id}
          hint="Required to reject. Recorded with your decision."
        >
          <Textarea
            id={id}
            rows={3}
            maxLength={500}
            value={note}
            onChange={(e) => {
              setNote(e.target.value)
            }}
          />
        </Field>
        <div className="flex flex-wrap gap-2">
          <Button
            loading={actions.approve.isPending}
            onClick={() => {
              actions.approve.mutate({ id: execution.id, ...(note ? { note } : {}) })
            }}
          >
            Approve simulation
          </Button>
          <Button
            type="submit"
            variant="secondary"
            loading={actions.reject.isPending}
            disabled={!note.trim()}
          >
            Reject
          </Button>
        </div>
      </form>
    </div>
  )
}

function StepItem({ step: s, index }: { step: ExecutionStep; index: number }) {
  const reason = describeReason(s.skipped_reason)
  const summary = typeof s.result?.['summary'] === 'string' ? s.result['summary'] : null
  return (
    <li className="border-l-2 border-border pl-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium text-text">
          {index}. {s.label}
        </span>
        <StepStatusBadge status={s.status} />
        {IMPACTFUL.has(s.action) ? (
          <span className="text-xs text-text-subtle">would be impactful if real</span>
        ) : null}
      </div>
      {s.depends_on.length > 0 ? (
        <p className="text-xs text-text-subtle">After: {s.depends_on.join(', ')}</p>
      ) : null}
      {reason ? <p className="mt-1 text-sm text-text-muted">{reason}</p> : null}
      {s.error ? (
        <p role="alert" className="mt-1 rounded-md bg-coral-soft p-2 text-sm text-coral-ink">
          {s.error}
        </p>
      ) : null}
      {summary ? <p className="mt-1 text-sm text-text">{summary}</p> : null}
      {s.result ? (
        <details className="mt-1 text-sm">
          <summary className="cursor-pointer text-accent-ink">Simulated result details</summary>
          <pre className="mt-1 max-h-72 overflow-auto rounded-md bg-surface-sunken p-3 text-xs [overflow-wrap:anywhere] whitespace-pre-wrap">
            {JSON.stringify(s.result, null, 2)}
          </pre>
        </details>
      ) : null}
    </li>
  )
}

function Item({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="type-overline text-text-subtle">{label}</dt>
      <dd className="mt-0.5 [overflow-wrap:anywhere] text-text">{children}</dd>
    </div>
  )
}
