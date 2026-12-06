import { describe, expect, it } from 'vitest'

import { detailsText, HIDDEN, maskSecrets } from './details'
import { EMPTY_FILTERS, resolveQuery, sanitizeFilters, toSearchParams } from './filters'
import { actorLink, auditPath, ipFilterPath, targetLink } from './links'

const from = (o: Record<string, string>) => sanitizeFilters((k) => o[k] ?? null)

describe('audit filters', () => {
  it('drops invalid values and keeps valid ones', () => {
    const f = from({ ip: 'nope', outcome: 'weird', actor_id: 'system', action: 'user.create' })
    expect(f.ip).toBe('')
    expect(f.outcome).toBe('')
    expect(f.actor_id).toBe('system')
    expect(f.action).toBe('user.create')
  })
  it('ignores a reversed custom range and prefers a named range', () => {
    const f = from({ from: '2026-12-02T00:00:00Z', to: '2026-12-01T00:00:00Z' })
    expect(f.to).toBe('')
    expect(from({ range: '24h', from: '2026-12-02T00:00:00Z' }).from).toBe('')
  })
  it('serialises stably and never includes a cursor', () => {
    const q = toSearchParams(from({ outcome: 'denied', action: 'a.b' })).toString()
    expect(q).toBe(toSearchParams(from({ action: 'a.b', outcome: 'denied' })).toString())
    expect(q).not.toContain('cursor')
  })
  it('resolves a relative range from the anchor', () => {
    const q = resolveQuery(from({ range: '1h' }), Date.parse('2026-12-01T12:00:00Z'), 'c9')
    expect(q.from).toBe('2026-12-01T11:00:00Z')
    expect(q.cursor).toBe('c9')
    expect(q.limit).toBe(50)
  })
})

describe('audit links', () => {
  const id = 'd'.repeat(24)
  it('links only well-formed ids', () => {
    expect(targetLink({ target_type: 'user', target_id: id })?.to).toBe(`/admin?user=${id}`)
    expect(targetLink({ target_type: 'api_key', target_id: id })?.to).toBe(`/admin?key=${id}`)
    expect(targetLink({ target_type: 'detection_rule', target_id: 'web.x' })?.to).toBe(
      '/rules?rule=web.x',
    )
    for (const bad of ['../x', 'a b', '', 'x'.repeat(30), '?a=1']) {
      expect(targetLink({ target_type: 'user', target_id: bad })).toBeNull()
    }
    expect(targetLink({ target_type: 'mystery', target_id: id })).toBeNull()
  })
  it('builds filtered audit paths and rejects bad ips', () => {
    expect(auditPath({})).toBe('/audit')
    expect(auditPath({ ...EMPTY_FILTERS, request_id: 'r-1' })).toBe('/audit?request_id=r-1')
    expect(ipFilterPath('<x>')).toBeNull()
    expect(actorLink('system')).toBeNull()
  })
})

describe('audit details masking', () => {
  it('hides secret-looking keys and key-shaped strings at any depth', () => {
    const { value, masked } = maskSecrets({
      Password: 'p',
      a: { Authorization: 'Bearer z' },
      b: ['soc_live_ABCDEFGHIJKLMNOPQRST'],
      ok: 1,
    })
    expect(JSON.stringify(value)).not.toMatch(/Bearer|ABCDEFGH|"p"/)
    expect(masked).toBe(3)
    expect(JSON.stringify(value)).toContain(HIDDEN)
  })
  it('makes control and direction characters visible', () => {
    expect(detailsText({ n: 'a‮b' }).text).not.toContain('‮')
  })
})
