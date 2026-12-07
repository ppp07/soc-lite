import { Plus, Trash2 } from 'lucide-react'
import { useId, useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router'

import type { PlaybookBody } from '../../api/response'
import type { ActionType, Playbook, StepCondition } from '../../api/schemas/response'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { Field, Select, TextInput, Textarea } from '../../components/ui/Field'
import { ROUTES } from '../../routes'
import { MutationFeedback } from '../workflow/MutationFeedback'
import { SEVERITY_OPTIONS } from '../workflow/meta'
import { ACTION_LABEL, IMPACTFUL } from './meta'
import { usePlaybookSave } from './queries'

const STATUSES = ['open', 'investigating', 'contained'] as const
const ACTIONS = Object.keys(ACTION_LABEL) as ActionType[]
const TARGETED: readonly ActionType[] = ['block_ip', 'disable_account', 'isolate_endpoint']

interface DraftStep {
  id: string
  action: ActionType
  depends_on: string[]
  condition: string // '' | has_ips | has_users | severity_at_least
  conditionSeverity: string
  explicit: boolean
  targets: string // comma separated
  durationMinutes: string
  maxAlerts: string
  channel: string
  template: string
  note: string
}

const blankStep = (n: number): DraftStep => ({
  id: `step_${n}`,
  action: 'collect_evidence',
  depends_on: [],
  condition: '',
  conditionSeverity: 'high',
  explicit: false,
  targets: '',
  durationMinutes: '60',
  maxAlerts: '20',
  channel: 'in_app',
  template: 'incident_summary',
  note: '',
})

function fromPlaybook(p: Playbook): DraftStep[] {
  return p.steps.map((s, i) => {
    const params = s.params
    const text = (key: string, fallback: string): string => {
      const v = params[key]
      return typeof v === 'string' || typeof v === 'number' ? String(v) : fallback
    }
    const list = (key: string) => (Array.isArray(params[key]) ? (params[key] as string[]) : [])
    return {
      ...blankStep(i + 1),
      id: s.id,
      action: s.action,
      depends_on: s.depends_on,
      condition: s.condition?.type ?? '',
      conditionSeverity: s.condition?.value ?? 'high',
      explicit: params['target'] === 'explicit',
      targets: [...list('ips'), ...list('accounts'), ...list('hosts')].join(', '),
      durationMinutes: text('duration_minutes', '60'),
      maxAlerts: text('max_alerts', '20'),
      channel: text('channel', 'in_app'),
      template: text('template', 'incident_summary'),
      note: typeof params['note'] === 'string' ? params['note'] : '',
    }
  })
}

/** The structured parameters for a step. Only fields the action defines are ever sent. */
function paramsOf(s: DraftStep): Record<string, unknown> {
  const targets = s.targets
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean)
  const own = s.action === 'disable_account' ? 'incident_users' : 'incident_ips'
  const target = s.explicit ? 'explicit' : own
  switch (s.action) {
    case 'block_ip':
      return { target, ips: s.explicit ? targets : [], duration_minutes: Number(s.durationMinutes) }
    case 'disable_account':
      return { target, accounts: s.explicit ? targets : [] }
    case 'isolate_endpoint':
      return { target, hosts: s.explicit ? targets : [] }
    case 'collect_evidence':
      return { max_alerts: Number(s.maxAlerts) }
    case 'notify_analyst':
      return { channel: s.channel, template: s.template, ...(s.note ? { note: s.note } : {}) }
  }
}

function conditionOf(s: DraftStep): StepCondition | null {
  if (!s.condition) return null
  if (s.condition === 'severity_at_least') {
    return { type: 'severity_at_least', value: s.conditionSeverity as StepCondition['value'] }
  }
  return { type: s.condition as 'has_ips' | 'has_users' }
}

export function PlaybookEditor({ playbook }: { playbook: Playbook | null }) {
  const uid = useId()
  const navigate = useNavigate()
  const save = usePlaybookSave(playbook?.id ?? null)
  const [name, setName] = useState(playbook?.name ?? '')
  const [description, setDescription] = useState(playbook?.description ?? '')
  const [enabled, setEnabled] = useState(playbook?.enabled ?? true)
  const [severities, setSeverities] = useState<string[]>(
    playbook?.severities ?? ['high', 'critical'],
  )
  const [statuses, setStatuses] = useState<string[]>(playbook?.incident_statuses ?? [...STATUSES])
  const [approval, setApproval] = useState(playbook?.requires_approval ?? true)
  const [steps, setSteps] = useState<DraftStep[]>(
    playbook ? fromPlaybook(playbook) : [blankStep(1)],
  )
  const impactful = steps.some((s) => IMPACTFUL.has(s.action))
  const mustApprove = impactful || approval

  const patch = (i: number, change: Partial<DraftStep>) => {
    setSteps((all) => all.map((s, n) => (n === i ? { ...s, ...change } : s)))
  }
  const toggle = (list: string[], value: string) =>
    list.includes(value) ? list.filter((v) => v !== value) : [...list, value]

  const submit = (event: FormEvent) => {
    event.preventDefault()
    const body: PlaybookBody = {
      name,
      description,
      enabled,
      severities,
      incident_statuses: statuses,
      requires_approval: mustApprove,
      steps: steps.map((s) => ({
        id: s.id.trim(),
        action: s.action,
        params: paramsOf(s),
        depends_on: s.depends_on,
        condition: conditionOf(s),
      })),
    }
    save.mutate(playbook ? { body, expectedVersion: playbook.version } : { body }, {
      onSuccess: (saved) => {
        if (!playbook) void navigate(`${ROUTES.response.path}/playbooks/${saved.id}`)
      },
    })
  }

  return (
    <form onSubmit={submit} className="space-y-section">
      <Card aria-labelledby={`${uid}-def`}>
        <CardHeader
          title={playbook ? `Edit “${playbook.name}”` : 'Playbook definition'}
          titleId={`${uid}-def`}
          description={
            playbook
              ? `Version ${playbook.version}. Saving creates version ${playbook.version + 1}; runs already requested keep the version they started with.`
              : undefined
          }
        />
        <CardBody className="space-y-4">
          <Field label="Name" htmlFor={`${uid}-name`}>
            <TextInput
              id={`${uid}-name`}
              required
              minLength={3}
              maxLength={80}
              value={name}
              onChange={(e) => {
                setName(e.target.value)
              }}
            />
          </Field>
          <Field label="Description" htmlFor={`${uid}-desc`}>
            <Textarea
              id={`${uid}-desc`}
              rows={2}
              maxLength={1000}
              value={description}
              onChange={(e) => {
                setDescription(e.target.value)
              }}
            />
          </Field>
          <fieldset>
            <legend className="mb-1 text-sm font-medium text-text">Applies to severities</legend>
            <div className="flex flex-wrap gap-4">
              {SEVERITY_OPTIONS.map((s) => (
                <label key={s} className="inline-flex items-center gap-2 capitalize">
                  <input
                    type="checkbox"
                    checked={severities.includes(s)}
                    onChange={() => {
                      setSeverities(toggle(severities, s))
                    }}
                  />
                  {s}
                </label>
              ))}
            </div>
          </fieldset>
          <fieldset>
            <legend className="mb-1 text-sm font-medium text-text">
              Applies while incident is
            </legend>
            <div className="flex flex-wrap gap-4">
              {STATUSES.map((s) => (
                <label key={s} className="inline-flex items-center gap-2 capitalize">
                  <input
                    type="checkbox"
                    checked={statuses.includes(s)}
                    onChange={() => {
                      setStatuses(toggle(statuses, s))
                    }}
                  />
                  {s}
                </label>
              ))}
            </div>
          </fieldset>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={mustApprove}
              disabled={impactful}
              onChange={(e) => {
                setApproval(e.target.checked)
              }}
            />
            Require administrator approval
            {impactful ? (
              <span className="text-sm text-text-muted">
                (always on: a step would be impactful if it were real)
              </span>
            ) : null}
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => {
                setEnabled(e.target.checked)
              }}
            />
            Enabled
          </label>
        </CardBody>
      </Card>

      <Card aria-labelledby={`${uid}-steps`}>
        <CardHeader
          title="Steps"
          titleId={`${uid}-steps`}
          description="Run in order. A step runs only after the steps it follows completed and its condition holds."
          actions={
            <Button
              variant="secondary"
              size="sm"
              disabled={steps.length >= 20}
              onClick={() => {
                setSteps([...steps, blankStep(steps.length + 1)])
              }}
              leadingIcon={<Plus className="size-4" aria-hidden="true" />}
            >
              Add step
            </Button>
          }
        />
        <CardBody>
          <ol className="space-y-6">
            {steps.map((s, i) => (
              <li key={i} className="space-y-3 rounded-md border border-border p-4">
                <div className="flex flex-wrap items-end gap-3">
                  <Field label={`Step ${i + 1} id`} htmlFor={`${uid}-id-${i}`}>
                    <TextInput
                      id={`${uid}-id-${i}`}
                      required
                      pattern="[a-z][a-z0-9_]{0,31}"
                      value={s.id}
                      onChange={(e) => {
                        patch(i, { id: e.target.value })
                      }}
                    />
                  </Field>
                  <Field label={`Step ${i + 1} action`} htmlFor={`${uid}-act-${i}`}>
                    <Select
                      id={`${uid}-act-${i}`}
                      value={s.action}
                      onChange={(e) => {
                        patch(i, { action: e.target.value as ActionType, explicit: false })
                      }}
                    >
                      {ACTIONS.map((a) => (
                        <option key={a} value={a}>
                          {ACTION_LABEL[a]} (simulated)
                        </option>
                      ))}
                    </Select>
                  </Field>
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={steps.length === 1}
                    aria-label={`Remove step ${i + 1}`}
                    onClick={() => {
                      const removed = s.id
                      setSteps(
                        steps
                          .filter((_, n) => n !== i)
                          .map((t) => ({
                            ...t,
                            depends_on: t.depends_on.filter((d) => d !== removed),
                          })),
                      )
                    }}
                    leadingIcon={<Trash2 className="size-4" aria-hidden="true" />}
                  >
                    Remove
                  </Button>
                </div>

                {TARGETED.includes(s.action) ? (
                  <div className="space-y-2">
                    <label className="flex items-center gap-2 text-sm">
                      <input
                        type="checkbox"
                        checked={s.explicit}
                        onChange={(e) => {
                          patch(i, { explicit: e.target.checked })
                        }}
                      />
                      Use a fixed list instead of the incident’s own targets
                    </label>
                    {s.explicit ? (
                      <Field
                        label={`Step ${i + 1} targets`}
                        htmlFor={`${uid}-tg-${i}`}
                        hint="Comma separated. Plain names or IP addresses only; they are never run as commands."
                      >
                        <TextInput
                          id={`${uid}-tg-${i}`}
                          value={s.targets}
                          onChange={(e) => {
                            patch(i, { targets: e.target.value })
                          }}
                        />
                      </Field>
                    ) : null}
                    {s.action === 'block_ip' ? (
                      <Field
                        label={`Step ${i + 1} block duration (minutes)`}
                        htmlFor={`${uid}-dur-${i}`}
                      >
                        <TextInput
                          id={`${uid}-dur-${i}`}
                          type="number"
                          min={5}
                          max={10080}
                          value={s.durationMinutes}
                          onChange={(e) => {
                            patch(i, { durationMinutes: e.target.value })
                          }}
                        />
                      </Field>
                    ) : null}
                  </div>
                ) : null}
                {s.action === 'collect_evidence' ? (
                  <Field label={`Step ${i + 1} alerts to summarise`} htmlFor={`${uid}-max-${i}`}>
                    <TextInput
                      id={`${uid}-max-${i}`}
                      type="number"
                      min={1}
                      max={50}
                      value={s.maxAlerts}
                      onChange={(e) => {
                        patch(i, { maxAlerts: e.target.value })
                      }}
                    />
                  </Field>
                ) : null}
                {s.action === 'notify_analyst' ? (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label={`Step ${i + 1} channel`} htmlFor={`${uid}-ch-${i}`}>
                      <Select
                        id={`${uid}-ch-${i}`}
                        value={s.channel}
                        onChange={(e) => {
                          patch(i, { channel: e.target.value })
                        }}
                      >
                        <option value="in_app">In app</option>
                        <option value="email">Email (not sent)</option>
                        <option value="chat">Chat (not sent)</option>
                      </Select>
                    </Field>
                    <Field label={`Step ${i + 1} template`} htmlFor={`${uid}-tp-${i}`}>
                      <Select
                        id={`${uid}-tp-${i}`}
                        value={s.template}
                        onChange={(e) => {
                          patch(i, { template: e.target.value })
                        }}
                      >
                        <option value="incident_summary">Incident summary</option>
                        <option value="containment_review">Containment review</option>
                        <option value="escalation">Escalation</option>
                      </Select>
                    </Field>
                    <Field
                      label={`Step ${i + 1} note`}
                      htmlFor={`${uid}-nt-${i}`}
                      className="sm:col-span-2"
                      hint="Plain text appended to the message."
                    >
                      <TextInput
                        id={`${uid}-nt-${i}`}
                        maxLength={200}
                        value={s.note}
                        onChange={(e) => {
                          patch(i, { note: e.target.value })
                        }}
                      />
                    </Field>
                  </div>
                ) : null}

                {i > 0 ? (
                  <fieldset>
                    <legend className="mb-1 text-sm font-medium text-text">Runs after</legend>
                    <div className="flex flex-wrap gap-4">
                      {steps.slice(0, i).map((earlier) => (
                        <label key={earlier.id} className="inline-flex items-center gap-2 text-sm">
                          <input
                            type="checkbox"
                            checked={s.depends_on.includes(earlier.id)}
                            onChange={() => {
                              patch(i, { depends_on: toggle(s.depends_on, earlier.id) })
                            }}
                          />
                          {earlier.id}
                        </label>
                      ))}
                    </div>
                  </fieldset>
                ) : null}

                <div className="flex flex-wrap items-end gap-3">
                  <Field label={`Step ${i + 1} condition`} htmlFor={`${uid}-cond-${i}`}>
                    <Select
                      id={`${uid}-cond-${i}`}
                      value={s.condition}
                      onChange={(e) => {
                        patch(i, { condition: e.target.value })
                      }}
                    >
                      <option value="">Always</option>
                      <option value="has_ips">Only if the incident has source IPs</option>
                      <option value="has_users">Only if the incident has accounts</option>
                      <option value="severity_at_least">Only if severity is at least…</option>
                    </Select>
                  </Field>
                  {s.condition === 'severity_at_least' ? (
                    <Field label={`Step ${i + 1} minimum severity`} htmlFor={`${uid}-cs-${i}`}>
                      <Select
                        id={`${uid}-cs-${i}`}
                        value={s.conditionSeverity}
                        onChange={(e) => {
                          patch(i, { conditionSeverity: e.target.value })
                        }}
                      >
                        {SEVERITY_OPTIONS.map((v) => (
                          <option key={v} value={v}>
                            {v}
                          </option>
                        ))}
                      </Select>
                    </Field>
                  ) : null}
                </div>
              </li>
            ))}
          </ol>
        </CardBody>
      </Card>

      <div>
        <Button type="submit" loading={save.isPending}>
          {playbook ? 'Save new version' : 'Create playbook'}
        </Button>
        <MutationFeedback mutation={save} success="Saved." />
      </div>
    </form>
  )
}
