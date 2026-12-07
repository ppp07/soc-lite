import { HttpResponse, http } from 'msw'

import type { Alert, AlertDetail, Incident, IncidentDetail, Role } from '../api/schemas/workflow'
import { setAccessToken } from '../api/session'
import { server } from './server'

const NOW = '2026-11-30T09:00:00Z'

export const makeAlert = (over: Partial<Alert> = {}): Alert => ({
  id: 'a'.repeat(24),
  source: 'rule',
  rule_key: 'auth.brute_force',
  rule_name: 'Brute-force login attempts',
  title: 'Repeated failed logins from 203.0.113.9',
  description: '25 failed logins in 2 minutes',
  severity: 'high',
  severity_reason: 'More than 20 failures',
  status: 'new',
  first_seen: NOW,
  last_seen: NOW,
  count: 25,
  entities: { ips: ['203.0.113.9'], users: ['root'] },
  mitre: [
    {
      tactic_id: 'TA0006',
      tactic: 'Credential Access',
      technique_id: 'T1110',
      technique: 'Brute Force',
    },
  ],
  evidence_event_ids: ['e1'],
  created_at: NOW,
  updated_at: NOW,
  assignee: null,
  incident: null,
  ...over,
})

export const makeAlertDetail = (over: Partial<AlertDetail> = {}): AlertDetail => ({
  ...makeAlert(),
  window_seconds: 300,
  rule_params: { threshold: 20 },
  details: {},
  evidence: [
    {
      id: 'e1',
      timestamp: NOW,
      category: 'authentication',
      action: 'ssh_login',
      outcome: 'failure',
      severity: 'medium',
      description: 'Failed SSH login for invalid user <b>root</b>',
      source_ip: '203.0.113.9',
      destination_ip: null,
      source_app: 'sshd',
    },
  ],
  ...over,
})

export const makeIncident = (over: Partial<Incident> = {}): Incident => ({
  id: 'b'.repeat(24),
  reference: 'INC-0001',
  title: 'SSH brute force campaign',
  description: 'Several sources attacking SSH',
  severity: 'high',
  priority: 'p2',
  status: 'open',
  assignee: null,
  alert_count: 1,
  created_by: 'ann',
  created_at: NOW,
  updated_at: NOW,
  origin: 'manual',
  entities: { ips: [], users: [] },
  ...over,
})

export const makeIncidentDetail = (over: Partial<IncidentDetail> = {}): IncidentDetail => ({
  ...makeIncident(),
  alerts: [makeAlert()],
  correlation: [],
  ...over,
})

export const page = <T>(items: T[], next_cursor: string | null = null) => ({ items, next_cursor })

const USERS: Record<Role, { id: string; username: string }> = {
  viewer: { id: '1'.repeat(24), username: 'vera' },
  analyst: { id: '2'.repeat(24), username: 'ann' },
  admin: { id: '3'.repeat(24), username: 'root' },
}

/** A login endpoint that signs in as the given role, plus the assignable-user directory. */
export function mockSession(role: Role = 'analyst') {
  const user = USERS[role]
  server.use(
    http.post('*/api/v1/auth/login', () =>
      HttpResponse.json({
        access_token: 'test-token',
        token_type: 'bearer',
        expires_in: 900,
        user: {
          ...user,
          email: `${user.username}@example.com`,
          role,
          is_active: true,
          created_at: NOW,
          last_login_at: null,
        },
      }),
    ),
    http.get('*/api/v1/users/assignable', () =>
      HttpResponse.json({
        items: [
          { ...USERS.analyst, role: 'analyst' },
          { ...USERS.admin, role: 'admin' },
        ],
      }),
    ),
  )
}

export const resetSession = () => {
  setAccessToken(null)
}
