import type { EventQuery } from '../../api/events'
import { hasHiddenCharacters } from '../../lib/safeText'

/**
 * The Events page's filters and how they travel: URL <-> state <-> API.
 *
 * URL text is untrusted (hand-edited, stale bookmarks, links from elsewhere). Every value is
 * checked against the rule the API applies, and a value the API would refuse is treated as "no
 * filter" rather than producing an error page. Nothing secret ever belongs in these parameters:
 * they are search terms, kept in the URL on purpose so a view can be shared.
 */
export const FILTER_KEYS = [
  'range',
  'from',
  'to',
  'source_app',
  'source_ip',
  'method',
  'status',
  'class',
  'path',
  'prefix',
  'host',
  'username',
] as const
export type FilterKey = (typeof FILTER_KEYS)[number]
export type Filters = Readonly<Record<FilterKey, string>>

export const EMPTY_FILTERS: Filters = Object.freeze(
  Object.fromEntries(FILTER_KEYS.map((k) => [k, ''])) as Record<FilterKey, string>,
)

export const PAGE_SIZE = 50
export const MAX_METADATA_WINDOW_MS = 7 * 86_400_000
export const DEFAULT_METADATA_WINDOW_MS = 86_400_000

export const RANGES = {
  '1h': { label: 'Last hour', ms: 3_600_000 },
  '24h': { label: 'Last 24 hours', ms: 86_400_000 },
  '7d': { label: 'Last 7 days', ms: 7 * 86_400_000 },
} as const
export type RangeKey = keyof typeof RANGES
const isRange = (v: string): v is RangeKey => Object.hasOwn(RANGES, v)

export const STATUS_CLASSES = ['1', '2', '3', '4', '5'] as const
export const COMMON_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] as const

const APP = /^[a-z0-9][a-z0-9._-]{0,63}$/
const METHOD = /^[A-Z][A-Z0-9_-]{0,31}$/
const HOST = /^[a-z0-9._:[\]-]{1,255}$/
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const IPV6 = /^[0-9a-fA-F:.]{2,45}$/
const LOCAL_TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/
export const EVENT_ID = /^[0-9a-f]{24}$/

const MIN_YEAR = 1970
const MAX_YEAR = 9998

export function isIp(value: string): boolean {
  const v4 = IPV4.exec(value)
  if (v4) return v4.slice(1).every((octet) => Number(octet) <= 255)
  return value.includes(':') && IPV6.test(value)
}

/** `YYYY-MM-DDTHH:MM[:SS]` read as UTC (the shape of a datetime-local input), or null. */
export function parseUtc(value: string): number | null {
  const m = LOCAL_TIME.exec(value)
  if (!m) return null
  const [, y, mo, d, h, mi, s] = m
  const year = Number(y)
  if (year < MIN_YEAR || year > MAX_YEAR) return null
  const ms = Date.UTC(year, Number(mo) - 1, Number(d), Number(h), Number(mi), Number(s ?? 0))
  const back = new Date(ms).toISOString() // reject 2026-02-31 and friends
  const expected = `${y}-${mo}-${d}T${h}:${mi}:${s ?? '00'}`
  return back.startsWith(expected) ? ms : null
}

/** The inverse, in the form a datetime-local input shows (minutes; seconds only if present). */
export function formatUtcInput(ms: number, withSeconds = false): string {
  const iso = new Date(ms).toISOString()
  return withSeconds ? iso.slice(0, 19) : iso.slice(0, 16)
}

const text = (value: string, max: number): string =>
  value.length >= 1 && value.length <= max && !hasHiddenCharacters(value) ? value : ''

/** Make any set of raw values (URL or form) into filters the API will accept. */
export function sanitizeFilters(raw: (key: FilterKey) => string | null): Filters {
  const get = (key: FilterKey) => (raw(key) ?? '').trim()
  const range = get('range')
  const status = get('status')
  const statusCode = /^\d{3}$/.test(status) && +status >= 100 && +status <= 599 ? status : ''
  const klass = get('class')
  const path = text(get('path'), 2048)
  const from = get('from')
  const to = get('to')
  const f = parseUtc(from) === null ? '' : from
  let t = parseUtc(to) === null ? '' : to
  const fromMs = f ? parseUtc(f) : null
  const toMs = t ? parseUtc(t) : null
  if (fromMs !== null && toMs !== null && fromMs >= toMs) t = '' // a reversed range is ignored
  const useRange = isRange(range)
  const ip = get('source_ip')
  return {
    range: useRange ? range : '',
    from: useRange ? '' : f,
    to: useRange ? '' : t,
    source_app: APP.test(get('source_app').toLowerCase()) ? get('source_app').toLowerCase() : '',
    source_ip: isIp(ip) ? ip : '',
    method: METHOD.test(get('method').toUpperCase()) ? get('method').toUpperCase() : '',
    status: statusCode,
    // A status code is the narrower request: when both arrive, it wins.
    class: statusCode ? '' : (STATUS_CLASSES as readonly string[]).includes(klass) ? klass : '',
    path,
    prefix: path ? '' : text(get('prefix'), 2048),
    host: HOST.test(get('host').toLowerCase()) ? get('host').toLowerCase() : '',
    username: text(get('username'), 128),
  }
}

export const hasActiveFilter = (f: Filters): boolean => FILTER_KEYS.some((k) => f[k] !== '')

/** Only non-empty values, in a stable order, so equal filters give equal URLs. */
export function toSearchParams(f: Filters): URLSearchParams {
  const params = new URLSearchParams()
  for (const key of FILTER_KEYS) if (f[key]) params.set(key, f[key])
  return params
}

/** The fields of a draft that were typed but would be dropped, by label. */
export function ignoredFields(draft: Filters): string[] {
  const clean = sanitizeFilters((k) => draft[k])
  const labels: Record<FilterKey, string> = {
    range: 'Time range',
    from: 'From',
    to: 'To',
    source_app: 'Application',
    source_ip: 'Source IP',
    method: 'Method',
    status: 'Status code',
    class: 'Status class',
    path: 'Path',
    prefix: 'Path prefix',
    host: 'Host',
    username: 'Username',
  }
  // Range overrides custom dates and status overrides class by design: not "invalid".
  const byDesign = new Set<FilterKey>([
    ...(draft.range && isRange(draft.range) ? (['from', 'to'] as const) : []),
    ...(clean.status ? (['class'] as const) : []),
    ...(clean.path ? (['prefix'] as const) : []),
  ])
  return FILTER_KEYS.filter(
    (k) => draft[k].trim() !== '' && clean[k] === '' && !byDesign.has(k),
  ).map((k) => labels[k])
}

const METADATA_KEYS: readonly FilterKey[] = [
  'method',
  'status',
  'class',
  'path',
  'prefix',
  'host',
  'username',
]
export const usesMetadataFilter = (f: Filters): boolean => METADATA_KEYS.some((k) => f[k] !== '')

const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z')

export interface ResolvedQuery {
  /** Null when the filters cannot be sent (see `problem`). */
  query: EventQuery | null
  problem: string | null
  /** The API needs a window for these filters and none was chosen: the last 24 hours was used. */
  defaultedWindow: boolean
}

/**
 * Filters to API parameters. `now` is fixed by the caller so a page of results, its next page and a
 * refetch all use the same window until the user refreshes. Filters on method, status, path or
 * username need a time window of at most 7 days (the API refuses anything else); the page applies
 * the last 24 hours when none was chosen and explains instead of sending a request that would fail.
 */
export function resolveQuery(f: Filters, now: number, cursor?: string): ResolvedQuery {
  const metadata = usesMetadataFilter(f)
  let from: number | undefined
  let to: number | undefined
  if (isRange(f.range)) {
    from = now - RANGES[f.range].ms
  } else {
    from = f.from ? (parseUtc(f.from) ?? undefined) : undefined
    to = f.to ? (parseUtc(f.to) ?? undefined) : undefined
  }
  let defaultedWindow = false
  if (metadata && from === undefined) {
    from = (to ?? now) - DEFAULT_METADATA_WINDOW_MS
    defaultedWindow = true
  }
  if (metadata && from !== undefined && (to ?? now) - from > MAX_METADATA_WINDOW_MS) {
    return {
      query: null,
      defaultedWindow,
      problem:
        'Filters on method, status, path, host or username search at most 7 days. Choose a shorter time range.',
    }
  }
  return {
    defaultedWindow,
    problem: null,
    query: {
      from: from === undefined ? undefined : iso(from),
      to: to === undefined ? undefined : iso(to),
      source_app: f.source_app || undefined,
      source_ip: f.source_ip || undefined,
      method: f.method || undefined,
      status_code: f.status ? Number(f.status) : undefined,
      status_class: f.class ? Number(f.class) : undefined,
      path: f.path || undefined,
      path_prefix: f.prefix || undefined,
      host: f.host || undefined,
      username: f.username || undefined,
      cursor,
      limit: PAGE_SIZE,
    },
  }
}
