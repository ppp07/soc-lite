import { describe, expect, it } from 'vitest'

import {
  EMPTY_FILTERS,
  MAX_METADATA_WINDOW_MS,
  PAGE_SIZE,
  ignoredFields,
  isIp,
  parseUtc,
  resolveQuery,
  sanitizeFilters,
  toSearchParams,
  type FilterKey,
  type Filters,
} from './filters'
import { eventPath, eventsFromIpPath, eventsPath } from './links'

const NOW = Date.UTC(2026, 10, 10, 12, 0, 0)
const from = (values: Partial<Record<FilterKey, string>>): Filters =>
  sanitizeFilters((k) => values[k] ?? null)

describe('sanitizeFilters', () => {
  it('keeps valid values and normalizes case', () => {
    const f = from({
      method: 'post',
      source_app: 'NGINX',
      source_ip: '203.0.113.9',
      status: '404',
      path: '/admin',
      username: 'alice',
      host: 'Shop.Test:8080',
      range: '24h',
    })
    expect(f).toMatchObject({
      method: 'POST',
      source_app: 'nginx',
      source_ip: '203.0.113.9',
      status: '404',
      path: '/admin',
      username: 'alice',
      host: 'shop.test:8080',
      range: '24h',
    })
  })

  it.each([
    ['method', 'GET /', 'method'],
    ['method', '1GET', 'method'],
    ['source_app', '-x', 'source_app'],
    ['source_app', 'a b', 'source_app'],
    ['source_ip', '999.1.1.1', 'source_ip'],
    ['source_ip', '1.2.3', 'source_ip'],
    ['source_ip', "1.2.3.4' OR 1=1", 'source_ip'],
    ['source_ip', 'abc', 'source_ip'],
    ['status', '99', 'status'],
    ['status', '600', 'status'],
    ['status', '40x', 'status'],
    ['class', '6', 'class'],
    ['class', '0', 'class'],
    ['range', '30d', 'range'],
    ['from', '2026-02-31T10:00', 'from'],
    ['from', 'garbage', 'from'],
    ['from', '1969-12-31T23:59', 'from'],
    ['path', 'a\nb', 'path'],
    ['path', 'a\u0000b', 'path'],
    ['path', 'x'.repeat(2049), 'path'],
    ['host', 'shop test', 'host'],
    ['host', 'a/b', 'host'],
    ['host', 'x'.repeat(256), 'host'],
    ['username', 'a\tb', 'username'],
    ['username', 'x'.repeat(129), 'username'],
  ] as const)('drops an invalid %s (%j)', (key, value, dropped) => {
    expect(from({ [key]: value })[dropped]).toBe('')
  })

  it('resolves the exclusive pairs the way the API does', () => {
    expect(from({ status: '404', class: '4' })).toMatchObject({ status: '404', class: '' })
    expect(from({ status: '999', class: '4' })).toMatchObject({ status: '', class: '4' })
    expect(from({ path: '/a', prefix: '/b' })).toMatchObject({ path: '/a', prefix: '' })
    expect(from({ prefix: '/b' })).toMatchObject({ prefix: '/b' })
  })

  it('lets a preset range win over custom dates and ignores a reversed range', () => {
    expect(from({ range: '1h', from: '2026-11-01T00:00', to: '2026-11-02T00:00' })).toMatchObject({
      range: '1h',
      from: '',
      to: '',
    })
    expect(from({ from: '2026-11-02T00:00', to: '2026-11-01T00:00' })).toMatchObject({
      from: '2026-11-02T00:00',
      to: '',
    })
  })

  it('never reads anything except the known keys', () => {
    const seen: string[] = []
    sanitizeFilters((k) => {
      seen.push(k)
      return null
    })
    expect(seen.sort()).toEqual(Object.keys(EMPTY_FILTERS).sort())
  })
})

describe('parseUtc and isIp', () => {
  it('reads datetime-local text as UTC, with or without seconds', () => {
    expect(parseUtc('2026-11-01T10:00')).toBe(Date.UTC(2026, 10, 1, 10, 0, 0))
    expect(parseUtc('2026-11-01T10:00:30')).toBe(Date.UTC(2026, 10, 1, 10, 0, 30))
    expect(parseUtc('2026-11-01 10:00')).toBeNull()
    expect(parseUtc('2026-13-01T10:00')).toBeNull()
    expect(parseUtc('2026-11-01T25:00')).toBeNull()
  })
  it('accepts IPv4 and IPv6 and nothing else', () => {
    for (const ok of ['0.0.0.0', '255.255.255.255', '::1', '2001:db8::1', '::ffff:1.2.3.4']) {
      expect(isIp(ok)).toBe(true)
    }
    for (const bad of ['256.0.0.1', '1.2.3', '1.2.3.4.5', 'host.test', '12345', ':', '']) {
      expect(isIp(bad)).toBe(false)
    }
  })
})

describe('toSearchParams', () => {
  it('writes only the non-empty values, so equal filters make equal URLs', () => {
    const f = from({ status: '404', path: '/a b&c=d', range: '24h' })
    expect(toSearchParams(f).toString()).toBe('range=24h&status=404&path=%2Fa+b%26c%3Dd')
    expect(toSearchParams(EMPTY_FILTERS).toString()).toBe('')
  })
  it('round-trips through the URL, hostile characters included', () => {
    const f = from({ path: '/x?y=1&z=<script>', username: 'a&b=c', method: 'get' })
    const again = from(Object.fromEntries(toSearchParams(f)))
    expect(again).toEqual(f)
  })
  it('carries nothing but search terms', () => {
    expect(Object.keys(EMPTY_FILTERS).join(' ')).not.toMatch(/token|key|secret|password|cursor|raw/)
  })
})

describe('resolveQuery', () => {
  it('sends nothing but the page size when no filter is set', () => {
    const r = resolveQuery(EMPTY_FILTERS, NOW)
    expect(r.problem).toBeNull()
    expect(r.defaultedWindow).toBe(false)
    expect(r.query).toMatchObject({ limit: PAGE_SIZE })
    expect(r.query?.from).toBeUndefined()
  })

  it('turns a preset into a window ending now', () => {
    const r = resolveQuery(from({ range: '1h' }), NOW)
    expect(r.query?.from).toBe('2026-11-10T11:00:00Z')
    expect(r.query?.to).toBeUndefined()
  })

  it('maps every filter to its API parameter', () => {
    const r = resolveQuery(
      from({
        range: '24h',
        source_app: 'nginx',
        source_ip: '203.0.113.9',
        method: 'GET',
        status: '404',
        path: '/admin',
        username: 'bob',
      }),
      NOW,
      'CUR',
    )
    expect(r.query).toEqual({
      from: '2026-11-09T12:00:00Z',
      to: undefined,
      source_app: 'nginx',
      source_ip: '203.0.113.9',
      method: 'GET',
      status_code: 404,
      status_class: undefined,
      path: '/admin',
      path_prefix: undefined,
      username: 'bob',
      cursor: 'CUR',
      limit: PAGE_SIZE,
    })
    const klass = resolveQuery(from({ class: '5', prefix: '/wp-', range: '1h' }), NOW).query
    expect(klass).toMatchObject({ status_class: 5, path_prefix: '/wp-', status_code: undefined })
  })

  it('uses the last 24 hours when a metadata filter has no window, and says so', () => {
    for (const filter of [
      { method: 'GET' },
      { status: '404' },
      { class: '4' },
      { path: '/a' },
      { prefix: '/a' },
      { username: 'bob' },
    ]) {
      const r = resolveQuery(from(filter), NOW)
      expect(r.defaultedWindow).toBe(true)
      expect(r.query?.from).toBe('2026-11-09T12:00:00Z')
    }
    // Filters the API does not restrict (application, address) do not force a window.
    expect(resolveQuery(from({ source_app: 'nginx' }), NOW).defaultedWindow).toBe(false)
    expect(resolveQuery(from({ source_ip: '203.0.113.9' }), NOW).query?.from).toBeUndefined()
  })

  it('does not send a request the API would refuse: more than 7 days with a metadata filter', () => {
    const wide = from({ status: '404', from: '2026-10-01T00:00', to: '2026-11-01T00:00' })
    const r = resolveQuery(wide, NOW)
    expect(r.query).toBeNull()
    expect(r.problem).toMatch(/at most 7 days/)
    // Exactly 7 days is allowed; so is any length without a metadata filter.
    expect(MAX_METADATA_WINDOW_MS).toBe(7 * 86_400_000)
    const seven = from({ status: '404', from: '2026-11-01T00:00', to: '2026-11-08T00:00' })
    expect(resolveQuery(seven, NOW).query).not.toBeNull()
    expect(
      resolveQuery(from({ from: '2026-10-01T00:00', to: '2026-11-01T00:00' }), NOW).query,
    ).not.toBeNull()
    // An open-ended custom start older than 7 days runs to "now".
    expect(resolveQuery(from({ status: '404', from: '2026-10-01T00:00' }), NOW).query).toBeNull()
  })

  it('anchors a custom end-only window to the 24 hours before it', () => {
    const r = resolveQuery(from({ status: '404', to: '2026-11-05T12:00' }), NOW)
    expect(r.query).toMatchObject({ from: '2026-11-04T12:00:00Z', to: '2026-11-05T12:00:00Z' })
  })
})

describe('ignoredFields', () => {
  it('names what was typed but will not be applied', () => {
    expect(ignoredFields({ ...EMPTY_FILTERS, status: '999', source_ip: 'nope' })).toEqual([
      'Source IP',
      'Status code',
    ])
    expect(ignoredFields({ ...EMPTY_FILTERS, path: 'a\nb' })).toEqual(['Path'])
  })
  it('does not call design precedence an error', () => {
    expect(ignoredFields({ ...EMPTY_FILTERS, status: '404', class: '4' })).toEqual([])
    expect(ignoredFields({ ...EMPTY_FILTERS, path: '/a', prefix: '/b' })).toEqual([])
    expect(ignoredFields({ ...EMPTY_FILTERS, range: '1h', from: '2026-11-01T00:00' })).toEqual([])
  })
  it('is empty for an untouched form', () => {
    expect(ignoredFields(EMPTY_FILTERS)).toEqual([])
  })
})

describe('links into the Events page', () => {
  const ID = 'a1'.repeat(12)
  it('builds a filtered path from an address', () => {
    expect(eventsFromIpPath('203.0.113.9')).toBe('/events?source_ip=203.0.113.9')
    expect(eventsFromIpPath('2001:db8::1')).toBe('/events?source_ip=2001%3Adb8%3A%3A1')
  })
  it('adds an alert window of whole minutes, five minutes either side', () => {
    expect(
      eventsFromIpPath('203.0.113.9', { from: '2026-11-01T10:00:30Z', to: '2026-11-01T10:07:10Z' }),
    ).toBe('/events?from=2026-11-01T09%3A55&to=2026-11-01T10%3A13&source_ip=203.0.113.9')
  })
  it('refuses anything that is not an address, so data cannot add parameters or leave the page', () => {
    for (const hostile of [
      '203.0.113.9&status=404',
      '//evil.test',
      'javascript:alert(1)',
      '1.2.3.4#x',
    ]) {
      expect(eventsFromIpPath(hostile)).toBeNull()
    }
  })
  it('opens one event by id, only for a real id', () => {
    expect(eventPath(ID)).toBe(`/events?event=${ID}`)
    for (const bad of ['', 'abc', `${ID}&x=1`, `../${ID}`, ID.toUpperCase(), `${ID}0`]) {
      expect(eventPath(bad)).toBeNull()
    }
    expect(eventsPath({}, 'not-an-id')).toBe('/events')
  })
  it('encodes values instead of concatenating them', () => {
    expect(eventsPath({ path: '/a&b=c#d', username: 'x y' })).toBe(
      '/events?path=%2Fa%26b%3Dc%23d&username=x+y',
    )
  })
})
