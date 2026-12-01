import { BrainCircuit } from 'lucide-react'

import type { AlertDetail, MlFeedbackVerdict } from '../../api/schemas/workflow'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { formatNumber } from '../../lib/format'
import { useAuth } from '../auth/useAuth'
import { DATA_KIND_LABEL } from '../ml/labels'
import { useMlFeedback } from '../ml/queries'
import { MutationFeedback } from '../workflow/MutationFeedback'

const VERDICTS: readonly { value: MlFeedbackVerdict; label: string }[] = [
  { value: 'true_positive', label: 'Real activity' },
  { value: 'false_positive', label: 'False alarm' },
  { value: 'unsure', label: 'Not sure' },
]

/** Why the model flagged this alert, in plain words, and a way for analysts to say if it was right. */
export function MlPanel({ alert }: { alert: AlertDetail }) {
  const { canWrite } = useAuth()
  const feedback = useMlFeedback(alert.id)
  const ml = alert.ml
  if (ml === null || ml === undefined) return null
  return (
    <Card aria-labelledby="ml-title">
      <CardHeader
        title="Why the model flagged this"
        titleId="ml-title"
        description="Machine-learning alert: advisory only. It never blocks anything."
        actions={
          <Badge tone="accent">
            <BrainCircuit className="size-3.5" aria-hidden="true" />
            ML
          </Badge>
        }
      />
      <CardBody className="space-y-4">
        <p className="[overflow-wrap:anywhere] text-text">{ml.explanation}</p>
        {ml.contributions.length > 0 ? (
          <ul className="space-y-1.5 text-sm">
            {ml.contributions.map((c) => (
              <li key={c.feature} className="rounded-md bg-surface-sunken p-2.5">
                <span className="font-medium text-text">{c.label}</span>{' '}
                <span className="text-text-muted">
                  is {c.direction} than usual: {formatNumber(c.value)} against a typical{' '}
                  {formatNumber(c.baseline)}
                </span>
              </li>
            ))}
          </ul>
        ) : null}
        <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
          <div>
            <dt className="type-overline text-text-subtle">Anomaly score</dt>
            <dd className="mt-0.5 type-data text-text">
              {ml.anomaly_score.toFixed(3)} (alert threshold {ml.threshold.toFixed(3)})
            </dd>
          </div>
          <div>
            <dt className="type-overline text-text-subtle">Model</dt>
            <dd className="mt-0.5 type-data [overflow-wrap:anywhere] text-text">
              {ml.model_version}
            </dd>
          </div>
          <div className="sm:col-span-2">
            <dt className="type-overline text-text-subtle">Trained on</dt>
            <dd className="mt-0.5 text-text">
              {DATA_KIND_LABEL[ml.training_data_kind] ?? ml.training_data_kind}
              {ml.training_data_kind === 'synthetic'
                ? ': a simulation, not real attacks. Treat the score as a prompt to look, not as a verdict.'
                : ''}
            </dd>
          </div>
        </dl>
        <p className="text-xs text-text-subtle">{ml.explanation_note}</p>
        {canWrite ? (
          <div>
            <p id="ml-verdict-label" className="mb-2 text-sm font-medium text-text">
              Was this alert useful?
            </p>
            <div role="group" aria-labelledby="ml-verdict-label" className="flex flex-wrap gap-2">
              {VERDICTS.map((v) => (
                <Button
                  key={v.value}
                  variant="secondary"
                  loading={feedback.isPending && feedback.variables.verdict === v.value}
                  onClick={() => {
                    feedback.mutate({ verdict: v.value })
                  }}
                >
                  {v.label}
                </Button>
              ))}
            </div>
            <MutationFeedback
              mutation={feedback}
              success="Thanks, your verdict was recorded. It does not change the model."
            />
          </div>
        ) : null}
      </CardBody>
    </Card>
  )
}
