import { ArrowLeft } from 'lucide-react'
import { Link, useParams } from 'react-router'

import { describeError } from '../../api/errors'
import type { Playbook } from '../../api/schemas/response'
import { PageHeader } from '../../components/PageHeader'
import { Badge } from '../../components/ui/Badge'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { ErrorState } from '../../components/ui/ErrorState'
import { Skeleton } from '../../components/ui/Skeleton'
import { formatUtcLongDateTime } from '../../lib/format'
import { ROUTES } from '../../routes'
import { useAuth } from '../auth/useAuth'
import { PlaybookEditor } from './PlaybookEditor'
import { ACTION_LABEL, IMPACTFUL } from './meta'
import { SimulationBanner } from './SimulationNotice'
import { usePlaybook } from './queries'

export default function PlaybookDetailPage() {
  const { playbookId = '' } = useParams()
  const creating = playbookId === 'new'
  return (
    <>
      <PageHeader title={creating ? 'New playbook' : 'Playbook'} />
      <Link
        to={`${ROUTES.response.path}?tab=playbooks`}
        className="-mt-4 mb-section inline-flex items-center gap-1.5 text-sm text-accent-ink underline-offset-2 hover:underline"
      >
        <ArrowLeft className="size-4" aria-hidden="true" />
        All playbooks
      </Link>
      <SimulationBanner />
      {creating ? <CreateGuard /> : <PlaybookView id={playbookId} />}
    </>
  )
}

function CreateGuard() {
  const { isAdmin } = useAuth()
  if (!isAdmin) {
    return <p className="text-text-muted">Only administrators can create playbooks.</p>
  }
  return <PlaybookEditor playbook={null} />
}

function PlaybookView({ id }: { id: string }) {
  const query = usePlaybook(id)
  const { isAdmin } = useAuth()
  if (query.isPending) {
    return (
      <div role="status">
        <span className="sr-only">Loading playbook…</span>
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
  return isAdmin ? <PlaybookEditor playbook={query.data} /> : <ReadOnly playbook={query.data} />
}

function ReadOnly({ playbook: p }: { playbook: Playbook }) {
  return (
    <Card aria-labelledby="pb-title">
      <CardHeader
        title={p.name}
        titleId="pb-title"
        description={`Version ${p.version}, updated ${formatUtcLongDateTime(p.updated_at)} UTC by ${p.updated_by}`}
        actions={
          <Badge tone={p.enabled ? 'ok' : 'neutral'}>{p.enabled ? 'Enabled' : 'Disabled'}</Badge>
        }
      />
      <CardBody className="space-y-4">
        {p.description ? <p className="whitespace-pre-wrap">{p.description}</p> : null}
        <p className="text-sm text-text-muted">
          Applies to {p.severities.join(', ')} incidents that are {p.incident_statuses.join(', ')}.{' '}
          {p.requires_approval ? 'An administrator must approve each run.' : 'No approval needed.'}
        </p>
        <ol aria-label="Playbook steps" className="space-y-3">
          {p.steps.map((s, i) => (
            <li key={s.id} className="border-l-2 border-border pl-4 text-sm">
              <span className="font-medium">
                {i + 1}. {ACTION_LABEL[s.action]}
              </span>{' '}
              <code className="text-xs text-text-subtle">{s.id}</code>
              {IMPACTFUL.has(s.action) ? (
                <span className="ml-2 text-xs text-text-subtle">would be impactful if real</span>
              ) : null}
              {s.depends_on.length ? (
                <p className="text-xs text-text-subtle">After: {s.depends_on.join(', ')}</p>
              ) : null}
              {s.condition ? (
                <p className="text-xs text-text-subtle">
                  Only if: {s.condition.type.replaceAll('_', ' ')}
                  {s.condition.value ? ` ${s.condition.value}` : ''}
                </p>
              ) : null}
            </li>
          ))}
        </ol>
        <p className="text-sm text-text-muted">You have read-only access to playbooks.</p>
      </CardBody>
    </Card>
  )
}
