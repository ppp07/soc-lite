import { Plus } from 'lucide-react'
import { useId, useState } from 'react'
import { Link, useSearchParams } from 'react-router'

import type { ExecutionStatus } from '../../api/schemas/response'
import { PageHeader } from '../../components/PageHeader'
import { Badge } from '../../components/ui/Badge'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { LinkButton } from '../../components/ui/LinkButton'
import { Select } from '../../components/ui/Field'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { ROUTES } from '../../routes'
import { useAuth } from '../auth/useAuth'
import { ListState } from '../workflow/ListState'
import { ExecutionList } from './ExecutionList'
import { EXECUTION_STATUS_META, EXECUTION_STATUSES } from './meta'
import { SimulationBanner } from './SimulationNotice'
import { useExecutions, usePlaybooks } from './queries'

const TABS = ['executions', 'playbooks'] as const
type Tab = (typeof TABS)[number]

export default function ResponsePage() {
  const [params, setParams] = useSearchParams()
  const tab: Tab = params.get('tab') === 'playbooks' ? 'playbooks' : 'executions'
  const { isAdmin } = useAuth()
  return (
    <>
      <PageHeader
        title={ROUTES.response.title}
        description="Simulated playbooks, approvals and action history."
      />
      <SimulationBanner />
      <div role="tablist" aria-label="Response sections" className="mb-section flex gap-2">
        {TABS.map((t) => (
          <button
            key={t}
            role="tab"
            id={`tab-${t}`}
            type="button"
            aria-selected={tab === t}
            aria-controls={`panel-${t}`}
            onClick={() => {
              setParams(t === 'executions' ? {} : { tab: t }, { replace: true })
            }}
            className={`min-h-10 rounded-md border px-4 text-sm font-medium ${
              tab === t
                ? 'border-transparent bg-accent-soft text-accent-ink'
                : 'border-border bg-surface text-text-muted hover:text-text'
            }`}
          >
            {t === 'executions' ? 'Executions' : 'Playbooks'}
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
        {tab === 'executions' ? <ExecutionsPanel /> : <PlaybooksPanel isAdmin={isAdmin} />}
      </div>
    </>
  )
}

function ExecutionsPanel() {
  const id = useId()
  const [status, setStatus] = useState<ExecutionStatus | ''>('')
  const query = useExecutions({ status: status ? [status] : [], limit: 25 })
  return (
    <Card aria-labelledby={`${id}-title`}>
      <CardHeader
        title="Executions"
        titleId={`${id}-title`}
        description="Newest first. Each run uses the playbook definition it was requested with."
        actions={
          <Select
            aria-label="Status"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value as ExecutionStatus | '')
            }}
          >
            <option value="">All statuses</option>
            {EXECUTION_STATUSES.map((s) => (
              <option key={s} value={s}>
                {EXECUTION_STATUS_META[s].label}
              </option>
            ))}
          </Select>
        }
      />
      <CardBody>
        <ExecutionList
          query={query}
          caption="Simulated playbook executions, newest first"
          empty={{
            title: status ? 'No executions match this status' : 'No executions yet',
            message: 'Start one from an incident page.',
          }}
        />
      </CardBody>
    </Card>
  )
}

function PlaybooksPanel({ isAdmin }: { isAdmin: boolean }) {
  const query = usePlaybooks()
  return (
    <Card aria-labelledby="playbooks-title">
      <CardHeader
        title="Playbooks"
        titleId="playbooks-title"
        description="Definitions of simulated response. Editing never changes a run that already started."
        actions={
          isAdmin ? (
            <LinkButton to={`${ROUTES.response.path}/playbooks/new`} size="sm">
              <Plus className="size-4" aria-hidden="true" />
              New playbook
            </LinkButton>
          ) : null
        }
      />
      <CardBody>
        <ListState
          query={query}
          label="playbooks"
          isEmpty={(d) => d.items.length === 0}
          empty={{
            title: 'No playbooks yet',
            message: isAdmin
              ? 'Create one, or run `python -m app.cli seed-playbooks` for starter examples.'
              : 'An administrator has not defined any playbooks yet.',
          }}
        >
          {(data) => (
            <Table caption="Playbook definitions">
              <THead>
                <Tr>
                  <Th>Name</Th>
                  <Th>Applies to</Th>
                  <Th>Steps</Th>
                  <Th>Approval</Th>
                  <Th>State</Th>
                </Tr>
              </THead>
              <tbody>
                {data.items.map((p) => (
                  <Tr key={p.id}>
                    <Td className="min-w-48">
                      <Link
                        to={`${ROUTES.response.path}/playbooks/${p.id}`}
                        className="font-medium text-accent-ink underline-offset-2 hover:underline"
                      >
                        {p.name}
                      </Link>{' '}
                      <span className="text-text-subtle">v{p.version}</span>
                    </Td>
                    <Td className="capitalize">{p.severities.join(', ')}</Td>
                    <Td>{p.steps.length}</Td>
                    <Td>{p.requires_approval ? 'Required' : 'Not required'}</Td>
                    <Td>
                      <Badge tone={p.enabled ? 'ok' : 'neutral'}>
                        {p.enabled ? 'Enabled' : 'Disabled'}
                      </Badge>
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          )}
        </ListState>
      </CardBody>
    </Card>
  )
}
