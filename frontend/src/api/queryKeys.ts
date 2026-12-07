/**
 * Query-key conventions
 *  - Keys are built ONLY here, never inline in components.
 *  - Shape: [domain, ...scope, kind, params]. Params are one plain, serialisable object, last.
 *  - Broader keys are prefixes of narrower ones, so `queryKeys.dashboard.all(source)` invalidates
 *    every dashboard query for that source.
 *  - Data that can come from more than one source carries the source in its key, so cached
 *    sample data can never be served as live data.
 */

/** Where data came from. `sample` is simulated; `live` is the real API. */
export type DataSource = 'sample' | 'live'
export type DashboardRange = '24h'
export type TopField = 'source_ip' | 'user'

export const queryKeys = {
  system: {
    health: () => ['system', 'health'] as const,
  },
  dashboard: {
    all: (source: DataSource) => ['dashboard', source] as const,
    summary: (source: DataSource, range: DashboardRange) =>
      ['dashboard', source, 'summary', { range }] as const,
    events: (source: DataSource, range: DashboardRange) =>
      ['dashboard', source, 'timeseries', { metric: 'events', interval: 'hour', range }] as const,
    alertsBySeverity: (source: DataSource, range: DashboardRange) =>
      ['dashboard', source, 'timeseries', { metric: 'alerts', interval: 'hour', range }] as const,
    top: (source: DataSource, field: TopField, limit: number, range: DashboardRange) =>
      ['dashboard', source, 'top', { field, limit, range }] as const,
  },
  alerts: {
    list: (source: DataSource, params: { limit: number }) =>
      ['alerts', source, 'list', params] as const,
    /** Everything about live alerts: invalidated after any alert mutation. */
    liveAll: () => ['alerts', 'live'] as const,
    liveList: (params: object) => ['alerts', 'live', 'list', params] as const,
    liveDetail: (id: string) => ['alerts', 'live', 'detail', id] as const,
    liveHistory: (id: string) => ['alerts', 'live', 'history', id] as const,
  },
  incidents: {
    list: (source: DataSource, params: { limit: number }) =>
      ['incidents', source, 'list', params] as const,
    liveAll: () => ['incidents', 'live'] as const,
    liveList: (params: object) => ['incidents', 'live', 'list', params] as const,
    liveDetail: (id: string) => ['incidents', 'live', 'detail', id] as const,
    liveTimeline: (id: string) => ['incidents', 'live', 'timeline', id] as const,
  },
  response: {
    all: () => ['response'] as const,
    actions: () => ['response', 'actions'] as const,
    playbooks: (params: object) => ['response', 'playbooks', params] as const,
    playbook: (id: string) => ['response', 'playbook', id] as const,
    executions: (params: object) => ['response', 'executions', params] as const,
    execution: (id: string) => ['response', 'execution', id] as const,
  },
  events: {
    all: () => ['events'] as const,
    list: (params: object) => ['events', 'list', params] as const,
    detail: (id: string) => ['events', 'detail', id] as const,
  },
  rules: {
    all: () => ['rules'] as const,
    list: () => ['rules', 'list'] as const,
  },
  audit: {
    list: (params: object) => ['audit', 'list', params] as const,
  },
  ml: {
    status: () => ['ml', 'status'] as const,
  },
  sources: {
    all: () => ['sources'] as const,
    list: () => ['sources', 'list'] as const,
    detail: (id: string) => ['sources', 'detail', id] as const,
  },
  apiKeys: {
    list: () => ['api-keys', 'list'] as const,
  },
  users: {
    all: () => ['users'] as const,
    list: () => ['users', 'list'] as const,
    assignable: () => ['users', 'assignable'] as const,
  },
} as const
