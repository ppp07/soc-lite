import type { AuditQuery } from '../../api/audit'
import { AUDIT_OUTCOMES } from '../../api/schemas/audit'
import { hasHiddenCharacters } from '../../lib/safeText'
import { formatUtcInput, isIp, parseUtc } from '../events/filters'

/**
 * The Audit page's filters and how they travel: URL <-> state <-> API. Same approach as Events:
 * URL text is untrusted, every value is checked against the rule the API applies, and a value the
 * API would refuse becomes "no filter". Filters are identifiers and enums only (there is no free
 * text search, on purpose), so they are safe to keep in the URL.
 */
export const FILTER_KEYS = [
  'range',
  'from',
  'to',
  'actor_id',
  'action',
  'outcome',
  'target_type',
  'target_id',
  'ip',
  'request_id',
] as const
export type FilterKey = (typeof FILTER_KEYS)[number]
export type Filters = Readonly<Record<FilterKey, string>>

export const EMPTY_FILTERS: Filters = Object.freeze(
  Object.fromEntries(FILTER_KEYS.map((k) => [k, ''])) as Record<FilterKey, string>,
)

export const PAGE_SIZE = 50

export const RANGES = {
  '1h': { label: 'Last hour', ms: 3_600_000 },
  '24h': { label: 'Last 24 hours', ms: 86_400_000 },
  '7d': { label: 'Last 7 days', ms: 7 * 86_400_000 },
  '30d': { label: 'Last 30 days', ms: 30 * 86_400_000 },
} as const
export type RangeKey = keyof typeof RANGES
const isRange = (v: string): v is RangeKey => Object.hasOwn(RANGES, v)

// The backend's own patterns (`AuditQuery`).
const ACTOR = /^([0-9a-f]{24}|system)$/
const ACTION = /^[a-z0-9_.]{1,64}$/
const TARGET_TYPE = /^[a-z0-9_.-]{1,32}$/
const TARGET_ID = /^[A-Za-z0-9._:-]{1,64}$/
const REQUEST_ID = /^[A-Za-z0-9._-]{1,64}$/
export const OBJECT_ID = /^[0-9a-f]{24}$/

/** Suggestions only: any action string the API accepts can be typed (renamed actions stay findable). */
export const KNOWN_ACTIONS = [
  'auth.login.success',
  'auth.login.failure',
  'auth.lockout',
  'auth.logout',
  'auth.sessions_revoked',
  'authz.denied',
  'user.create',
  'user.update',
  'user.role_change',
  'user.deactivate',
  'user.reactivate',
  'apikey.create',
  'apikey.revoke',
  'source.create',
  'source.update',
  'source.key_create',
  'source.key_rotate',
  'rule.enable',
  'rule.disable',
  'rule.params_update',
  'detection.run',
  'alert.status_change',
  'incident.create',
  'incident.auto_create',
  'incident.auto_link',
  'incident.auto_reopen',
  'incident.correlate',
  'playbook.create',
  'playbook.update',
  'response.request',
  'response.approve',
  'response.reject',
  'response.cancel',
  'response.run',
  'response.finish',
  'response.recover',
  'audit.read',
] as const

const clean = (value: string, pattern: RegExp): string =>
  pattern.test(value) && !hasHiddenCharacters(value) ? value : ''

export function sanitizeFilters(raw: (key: FilterKey) => string | null): Filters {
  const get = (key: FilterKey) => (raw(key) ?? '').trim()
  const range = get('range')
  const from = get('from')
  const to = get('to')
  const f = parseUtc(from) === null ? '' : from
  let t = parseUtc(to) === null ? '' : to
  const fromMs = f ? parseUtc(f) : null
  const toMs = t ? parseUtc(t) : null
  if (fromMs !== null && toMs !== null && fromMs >= toMs) t = '' // a reversed range is ignored
  const useRange = isRange(range)
  const ip = get('ip')
  const outcome = get('outcome')
  return {
    range: useRange ? range : '',
    from: useRange ? '' : f,
    to: useRange ? '' : t,
    actor_id: clean(get('actor_id'), ACTOR),
    action: clean(get('action'), ACTION),
    outcome: (AUDIT_OUTCOMES as readonly string[]).includes(outcome) ? outcome : '',
    target_type: clean(get('target_type'), TARGET_TYPE),
    target_id: clean(get('target_id'), TARGET_ID),
    ip: isIp(ip) ? ip : '',
    request_id: clean(get('request_id'), REQUEST_ID),
  }
}

export const hasActiveFilter = (f: Filters): boolean => FILTER_KEYS.some((k) => f[k] !== '')

/** Only non-empty values, in a stable order, so equal filters give equal URLs. */
export function toSearchParams(f: Filters): URLSearchParams {
  const params = new URLSearchParams()
  for (const key of FILTER_KEYS) if (f[key]) params.set(key, f[key])
  return params
}

const LABELS: Record<FilterKey, string> = {
  range: 'Time range',
  from: 'From',
  to: 'To',
  actor_id: 'Actor',
  action: 'Action',
  outcome: 'Outcome',
  target_type: 'Target type',
  target_id: 'Target ID',
  ip: 'IP address',
  request_id: 'Request ID',
}

/** The fields of a draft that were typed but would be dropped, by label. */
export function ignoredFields(draft: Filters): string[] {
  const clean = sanitizeFilters((k) => draft[k])
  const byDesign = new Set<FilterKey>(draft.range && isRange(draft.range) ? ['from', 'to'] : [])
  return FILTER_KEYS.filter(
    (k) => draft[k].trim() !== '' && clean[k] === '' && !byDesign.has(k),
  ).map((k) => LABELS[k])
}

const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z')

/** `now` is fixed by the caller so the pages of one result set share a window until a refresh. */
export function resolveQuery(f: Filters, now: number, cursor?: string): AuditQuery {
  let from: number | undefined
  let to: number | undefined
  if (isRange(f.range)) {
    from = now - RANGES[f.range].ms
  } else {
    from = f.from ? (parseUtc(f.from) ?? undefined) : undefined
    to = f.to ? (parseUtc(f.to) ?? undefined) : undefined
  }
  return {
    from: from === undefined ? undefined : iso(from),
    to: to === undefined ? undefined : iso(to),
    actor_id: f.actor_id || undefined,
    action: f.action || undefined,
    outcome: f.outcome || undefined,
    target_type: f.target_type || undefined,
    target_id: f.target_id || undefined,
    ip: f.ip || undefined,
    request_id: f.request_id || undefined,
    cursor,
    limit: PAGE_SIZE,
  }
}

export { formatUtcInput }
