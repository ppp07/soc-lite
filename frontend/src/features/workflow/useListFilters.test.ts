import { describe, expect, it } from 'vitest'

import { listAlerts } from '../../api/workflow'
import { toListParams, validDay, type Filters } from './useListFilters'

const filters = (over: Partial<Filters> = {}): Filters => ({
  status: '',
  severity: '',
  assignee: '',
  from: '',
  to: '',
  ...over,
})

describe('validDay', () => {
  it.each(['2026-11-30', '2024-02-29', '1999-01-01'])('accepts %s', (d) => {
    expect(validDay(d)).toBe(d)
  })

  it.each([
    'abc',
    '',
    '2026-13-01',
    '2026-02-30',
    '2025-02-29',
    '2026-1-1',
    '2026-11-30T00:00:00Z',
    '<script>',
    '9999999-01-01',
  ])('rejects %j', (d) => {
    expect(validDay(d)).toBe('')
  })
})

describe('toListParams', () => {
  it('drops malformed dates instead of throwing', () => {
    const params = toListParams(filters({ from: 'nope', to: '2026-02-31' }), undefined)
    expect(params.from).toBe('')
    expect(params.to).toBe('')
  })

  it('ignores a reversed range (the API would reject it)', () => {
    const params = toListParams(filters({ from: '2026-11-30', to: '2026-11-01' }), undefined)
    expect([params.from, params.to]).toEqual(['', ''])
  })

  it('keeps a valid range and the other filters', () => {
    const params = toListParams(
      filters({ from: '2026-11-01', to: '2026-11-02', status: 'new', severity: 'high' }),
      'cur',
    )
    expect(params).toMatchObject({
      from: '2026-11-01',
      to: '2026-11-02',
      status: ['new'],
      severity: ['high'],
      cursor: 'cur',
    })
  })

  it('never makes the API call builder throw, whatever the URL says', async () => {
    for (const bad of ['abc', '2026-99-99', '%00', '😀']) {
      const params = toListParams(filters({ from: bad, to: bad }), undefined)
      // An already-aborted signal makes the call fail fast; the failure must be the client's
      // own cancellation, not a RangeError from building the request.
      await expect(listAlerts(params, AbortSignal.abort())).rejects.toMatchObject({
        kind: 'aborted',
      })
    }
  })
})
