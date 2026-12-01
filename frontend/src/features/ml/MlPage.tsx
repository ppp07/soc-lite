import { BrainCircuit, Play } from 'lucide-react'

import { describeError } from '../../api/errors'
import type { MlStatus } from '../../api/ml'
import { EmptyState } from '../../components/EmptyState'
import { PageHeader } from '../../components/PageHeader'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { ErrorState } from '../../components/ui/ErrorState'
import { Skeleton } from '../../components/ui/Skeleton'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { formatNumber, formatUtcLongDateTime } from '../../lib/format'
import { ROUTES } from '../../routes'
import { useAuth } from '../auth/useAuth'
import { MutationFeedback } from '../workflow/MutationFeedback'
import { DATA_KIND_LABEL } from './labels'
import { useMlStatus, useStartMlRun } from './queries'

const pct = (v: number | null | undefined): string =>
  v === null || v === undefined ? 'Unavailable' : `${(v * 100).toFixed(1)}%`
const range = (ci: readonly [number, number] | null | undefined): string =>
  ci ? ` (95% range ${(ci[0] * 100).toFixed(0)}–${(ci[1] * 100).toFixed(0)}%)` : ''
const num = (v: number | null | undefined): string =>
  v === null || v === undefined ? 'Unavailable' : v.toFixed(3)

const RUN_STATUS_TEXT: Record<NonNullable<MlStatus['last_run']>['status'], string> = {
  ok: 'Completed',
  no_model: 'No model is trained yet',
  model_error: 'The model could not be loaded or verified; rule detection is unaffected',
  timeout: 'Scoring took too long and was stopped; rule detection is unaffected',
  error: 'Scoring failed; rule detection is unaffected',
  disabled: 'ML scoring is switched off',
}

export default function MlPage() {
  const query = useMlStatus()
  return (
    <>
      <PageHeader
        title={ROUTES.ml.title}
        description="Isolation Forest anomaly detection. It complements the rules and is advisory: it raises alerts for analysts to judge and never blocks anyone."
      />
      {query.isPending ? (
        <div role="status">
          <span className="sr-only">Loading ML status…</span>
          <Skeleton className="h-48 w-full" />
        </div>
      ) : query.data === undefined ? (
        <ErrorState
          title={describeError(query.error).title}
          message={describeError(query.error).message}
          requestId={describeError(query.error).requestId}
          retrying={query.isFetching}
          onRetry={() => {
            void query.refetch()
          }}
        />
      ) : (
        <MlBody status={query.data} />
      )}
    </>
  )
}

function MlBody({ status }: { status: MlStatus }) {
  const { isAdmin } = useAuth()
  const run = useStartMlRun()
  const model = status.model
  return (
    <div className="space-y-section">
      <p className="max-w-prose text-sm text-text-muted">{status.notice}</p>

      <Card aria-labelledby="ml-model-title">
        <CardHeader
          title="Active model"
          titleId="ml-model-title"
          actions={
            isAdmin && status.enabled ? (
              <Button
                variant="secondary"
                loading={run.isPending || status.running}
                onClick={() => {
                  run.mutate()
                }}
                leadingIcon={<Play className="size-4" aria-hidden="true" />}
              >
                Run scoring now
              </Button>
            ) : undefined
          }
        />
        <CardBody className="space-y-4">
          <MutationFeedback mutation={run} success="Scoring started in the background." />
          {!status.enabled ? (
            <p className="text-text-muted">
              ML scoring is switched off on this deployment (<code>SOC_ML_ENABLED</code>).
            </p>
          ) : null}
          {model === null ? (
            <EmptyState icon={BrainCircuit} title="No model trained yet">
              An operator trains a model with <code>python -m app.cli ml-train</code>. Until then no
              ML alerts are raised and the rule engine works as usual.
            </EmptyState>
          ) : (
            <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
              <Item label="Version">
                <span className="type-data [overflow-wrap:anywhere]">{model.version}</span>
              </Item>
              <Item label="Trained">
                <time dateTime={model.created_at}>
                  {formatUtcLongDateTime(model.created_at)} UTC
                </time>
              </Item>
              <Item label="Training data">
                <Badge tone={model.training_data_kind === 'synthetic' ? 'coral' : 'neutral'}>
                  {DATA_KIND_LABEL[model.training_data_kind] ?? model.training_data_kind}
                </Badge>{' '}
                {model.training_windows === null
                  ? null
                  : `${formatNumber(model.training_windows)} windows`}
              </Item>
              <Item label="Alert threshold">
                <span className="type-data">{model.threshold.toFixed(3)}</span> (anomaly score)
              </Item>
            </dl>
          )}
        </CardBody>
      </Card>

      {model !== null ? <Evaluation evaluation={model.evaluation} /> : null}

      <Card aria-labelledby="ml-run-title">
        <CardHeader title="Last scoring run" titleId="ml-run-title" />
        <CardBody>
          {status.last_run === null ? (
            <p className="text-text-muted">
              No run since this server started. Runs are periodic (if configured) or started by an
              administrator.
            </p>
          ) : (
            <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
              <Item label="Result">{RUN_STATUS_TEXT[status.last_run.status]}</Item>
              <Item label="Finished">
                <time dateTime={status.last_run.finished_at}>
                  {formatUtcLongDateTime(status.last_run.finished_at)} UTC
                </time>
              </Item>
              <Item label="Windows scored">{formatNumber(status.last_run.windows_scored)}</Item>
              <Item label="Unusual windows">{formatNumber(status.last_run.anomalies)}</Item>
              <Item label="Alerts created">{formatNumber(status.last_run.alerts_created)}</Item>
              <Item label="Already alerted or closed">
                {formatNumber(status.last_run.alerts_unchanged + status.last_run.alerts_suppressed)}
              </Item>
            </dl>
          )}
        </CardBody>
      </Card>

      <Card aria-labelledby="ml-feedback-title">
        <CardHeader
          title="Analyst feedback"
          titleId="ml-feedback-title"
          description="Verdicts on ML alerts"
        />
        <CardBody className="space-y-2 text-sm">
          <p>
            {formatNumber(status.feedback.true_positive)} real,{' '}
            {formatNumber(status.feedback.false_positive)} false alarms,{' '}
            {formatNumber(status.feedback.unsure)} unsure.{' '}
            <strong>
              Precision from verdicts:{' '}
              {status.feedback.precision === null
                ? `unavailable until ${formatNumber(status.feedback.minimum_judged_for_precision)} alerts are judged`
                : pct(status.feedback.precision)}
            </strong>
          </p>
          <p className="text-text-muted">{status.feedback.note}</p>
        </CardBody>
      </Card>
    </div>
  )
}

function Evaluation({ evaluation }: { evaluation: NonNullable<MlStatus['model']>['evaluation'] }) {
  const m = evaluation.metrics
  if (m === undefined) return null
  const synthetic = evaluation.data_kind === 'synthetic'
  return (
    <Card aria-labelledby="ml-eval-title">
      <CardHeader
        title="Evaluation"
        titleId="ml-eval-title"
        actions={synthetic ? <Badge tone="coral">Simulated data</Badge> : undefined}
      />
      <CardBody className="space-y-4">
        {evaluation.notice ? (
          <p role="note" className="rounded-md bg-surface-sunken p-3 text-sm text-text">
            {evaluation.notice}
          </p>
        ) : null}
        {evaluation.sample_size_notice ? (
          <p className="text-sm text-text-muted">{evaluation.sample_size_notice}</p>
        ) : null}
        <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-3">
          <Item label="Precision">
            {pct(m.precision)}
            {range(m.confidence_intervals_95?.['precision'])}
          </Item>
          <Item label="Recall">
            {pct(m.recall)}
            {range(m.confidence_intervals_95?.['recall'])}
          </Item>
          <Item label="False-positive rate">
            {pct(m.false_positive_rate)}
            {range(m.confidence_intervals_95?.['false_positive_rate'])}
          </Item>
          <Item label="F1">{num(m.f1)}</Item>
          <Item label="ROC AUC">{num(m.roc_auc)}</Item>
          <Item label="Average precision">{num(m.average_precision)}</Item>
          {m.prevalence !== undefined ? (
            <Item label="Attack share">{pct(m.prevalence)}</Item>
          ) : null}
          {m.holdout_alert_rate !== undefined ? (
            <Item label="Holdout alert rate">{pct(m.holdout_alert_rate)}</Item>
          ) : null}
        </dl>
        {m.projected_precision_by_prevalence ? (
          <p className="text-sm text-text-muted">
            Projection from the measured recall and false-positive rate (not a measurement): if
            attacks were 1% of windows, precision would be about{' '}
            {pct(m.projected_precision_by_prevalence['0.01'])}; at 0.1%, about{' '}
            {pct(m.projected_precision_by_prevalence['0.001'])}. Rare attacks mean most alerts would
            be false alarms.
          </p>
        ) : null}
        {evaluation.per_scenario ? (
          <Table caption="Detection by simulated scenario">
            <THead>
              <Tr>
                <Th>Scenario</Th>
                <Th>Injected</Th>
                <Th>Detected</Th>
                <Th>Recall</Th>
              </Tr>
            </THead>
            <tbody>
              {Object.entries(evaluation.per_scenario).map(([name, s]) => (
                <Tr key={name}>
                  <Td>{name.replaceAll('_', ' ')}</Td>
                  <Td>{formatNumber(s.injected)}</Td>
                  <Td>{formatNumber(s.detected)}</Td>
                  <Td>
                    {pct(s.recall_of_injected)}
                    {range(s.recall_ci_95)}
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        ) : null}
      </CardBody>
    </Card>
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
