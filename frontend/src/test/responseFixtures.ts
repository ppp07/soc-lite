import type { Execution, ExecutionDetail, ExecutionStep, Playbook } from '../api/schemas/response'

const NOW = '2026-12-07T09:00:00Z'
export const PB_ID = 'p'.repeat(24)
export const EX_ID = 'e'.repeat(24)
export const INC_ID = 'b'.repeat(24)

export const makeStep = (over: Partial<ExecutionStep> = {}): ExecutionStep => ({
  id: 'evidence',
  action: 'collect_evidence',
  label: 'Collect evidence summary',
  status: 'pending',
  depends_on: [],
  condition: null,
  started_at: null,
  finished_at: null,
  skipped_reason: null,
  error: null,
  result: null,
  ...over,
})

export const makePlaybook = (over: Partial<Playbook> = {}): Playbook => ({
  id: PB_ID,
  name: 'Contain a brute-force source',
  description: 'Simulated containment',
  enabled: true,
  severities: ['high', 'critical'],
  incident_statuses: ['open', 'investigating', 'contained'],
  requires_approval: true,
  steps: [
    { id: 'evidence', action: 'collect_evidence', params: { max_alerts: 20 }, depends_on: [] },
    {
      id: 'block',
      action: 'block_ip',
      params: { target: 'incident_ips', ips: [], duration_minutes: 60 },
      depends_on: ['evidence'],
      condition: { type: 'has_ips' },
    },
  ],
  version: 1,
  definition_hash: 'a'.repeat(64),
  created_by: 'root',
  created_at: NOW,
  updated_by: 'root',
  updated_at: NOW,
  ...over,
})

export const makeExecution = (over: Partial<Execution> = {}): Execution => ({
  id: EX_ID,
  reference: 'RSP-000001',
  incident: { id: INC_ID, reference: 'INC-0001' },
  playbook: {
    id: PB_ID,
    name: 'Contain a brute-force source',
    version: 1,
    definition_hash: 'a'.repeat(64),
  },
  status: 'pending_approval',
  requested_by: { id: '2'.repeat(24), username: 'ann' },
  requested_at: NOW,
  note: null,
  approval: { required: true, decision: null, decided_by: null, decided_at: null, note: null },
  started_at: null,
  finished_at: null,
  cancel_requested: false,
  cancelled_by: null,
  steps: [
    makeStep(),
    makeStep({
      id: 'block',
      action: 'block_ip',
      label: 'Block suspicious IP',
      depends_on: ['evidence'],
    }),
  ],
  summary: { total: 2, completed: 0, failed: 0, skipped: 0, cancelled: 0 },
  simulated: true,
  real_world_effect: 'none',
  notice: 'Simulation only.',
  ...over,
})

export const makeExecutionDetail = (over: Partial<ExecutionDetail> = {}): ExecutionDetail => ({
  ...makeExecution(),
  playbook_snapshot: {},
  ...over,
})
