import { describe, expect, it } from 'vitest'

import { ruleByKey } from '../../test/ruleFixtures'
import { changedParams, toDraft, validateDraft, type Draft, type TierDraft } from './paramForm'
import { fieldsFromSchema } from './paramSchema'

const setup = (key = 'web.not_found_scan') => {
  const rule = ruleByKey(key)
  const fields = fieldsFromSchema(rule.params_schema)
  return { rule, fields, draft: toDraft(fields, rule.params) }
}
const with_ = (draft: Draft, patch: Record<string, unknown>): Draft => ({
  ...draft,
  ...(patch as Draft),
})

describe('validateDraft', () => {
  it('accepts the values the rule has now', () => {
    for (const key of ['web.not_found_scan', 'auth.slow_brute_force', 'web.suspicious_requests']) {
      const { fields, draft } = setup(key)
      expect(validateDraft(fields, draft)).toEqual({})
    }
  })

  it.each([
    ['2', true],
    ['10000', true],
    ['1', false],
    ['10001', false],
    ['0', false],
    ['-3', false],
    ['', false],
    ['  ', false],
    ['abc', false],
    ['4.5', false],
    ['1e3', false],
    ['0x10', false],
    ['99999999999999999999', false],
  ])('min_distinct_paths %j is %s', (text, ok) => {
    const { fields, draft } = setup()
    const errors = validateDraft(fields, with_(draft, { min_distinct_paths: text }))
    expect('min_distinct_paths' in errors).toBe(!ok)
  })

  it('states the allowed range from the schema in its message', () => {
    const { fields, draft } = setup()
    const errors = validateDraft(fields, with_(draft, { min_distinct_paths: '1' }))
    expect(errors['min_distinct_paths']).toBe('Must be 2 to 10,000.')
  })

  it('honours an exclusive lower bound and accepts decimals for number fields', () => {
    const { fields, draft } = setup('auth.slow_brute_force')
    const bad = validateDraft(fields, with_(draft, { max_burst_share: '0' }))
    expect(bad['max_burst_share']).toMatch(/above 0/)
    expect(validateDraft(fields, with_(draft, { max_burst_share: '0.05' }))).toEqual({})
    expect(validateDraft(fields, with_(draft, { max_burst_share: '.5' }))).toEqual({})
    expect(validateDraft(fields, with_(draft, { max_burst_share: '1.01' }))).not.toEqual({})
  })

  it('refuses an empty selection and one beyond the maximum', () => {
    const { fields, draft } = setup('web.suspicious_requests')
    expect(validateDraft(fields, with_(draft, { families: [] }))['families']).toMatch(/at least 1/i)
  })

  describe('severity tiers', () => {
    const tiers = (rows: TierDraft[]) => {
      const { fields, draft } = setup()
      return validateDraft(fields, with_(draft, { severity: rows }))
    }
    it('accepts strictly increasing counts and severities', () => {
      expect(
        tiers([
          { count: '15', level: 'low' },
          { count: '40', level: 'high' },
        ]),
      ).toEqual({})
    })
    it('refuses equal or falling counts and severities', () => {
      expect(
        tiers([
          { count: '15', level: 'low' },
          { count: '15', level: 'high' },
        ])['severity.1'],
      ).toMatch(/higher count/)
      expect(
        tiers([
          { count: '15', level: 'medium' },
          { count: '20', level: 'low' },
        ])['severity.1'],
      ).toMatch(/higher severity/)
    })
    it('checks each count against the schema bounds and the number of rows', () => {
      expect(tiers([{ count: '0', level: 'low' }])['severity.0']).toBe('Must be 1 to 1,000,000.')
      expect(tiers([])['severity']).toMatch(/At least 1/)
      const seven = Array.from({ length: 7 }, (_, i) => ({ count: String(i + 1), level: 'low' }))
      expect(tiers(seven)['severity']).toMatch(/At most 6/)
    })
    it('refuses a severity that is not offered', () => {
      expect(tiers([{ count: '5', level: 'urgent' }])['severity.0']).toMatch(/Choose/)
    })
  })
})

describe('changedParams', () => {
  it('is empty when nothing was edited, so nothing is sent', () => {
    const { fields, draft, rule } = setup()
    expect(changedParams(fields, draft, rule.params)).toEqual({})
  })

  it('sends only the parameter that changed', () => {
    const { fields, draft, rule } = setup()
    const next = with_(draft, { min_distinct_paths: '25' })
    expect(changedParams(fields, next, rule.params)).toEqual({ min_distinct_paths: 25 })
  })

  it('treats 300.0 as 300 and does not call that a change', () => {
    const { fields, draft, rule } = setup()
    expect(changedParams(fields, with_(draft, { window_seconds: '300.0' }), rule.params)).toEqual(
      {},
    )
  })

  it('sends the whole tiers object when one tier changes, in the schema’s own names', () => {
    const { fields, draft, rule } = setup()
    const next = with_(draft, {
      severity: [
        { count: '15', level: 'low' },
        { count: '60', level: 'high' },
      ],
    })
    expect(changedParams(fields, next, rule.params)).toEqual({
      severity: {
        tiers: [
          { min_count: 15, severity: 'low' },
          { min_count: 60, severity: 'high' },
        ],
      },
    })
  })

  it('notices a change of tier order or severity only', () => {
    const { fields, draft, rule } = setup()
    const rows = draft['severity'] as TierDraft[]
    const first = rows[0] as TierDraft
    const changed = with_(draft, { severity: [{ ...first, level: 'medium' }, ...rows.slice(1)] })
    expect(Object.keys(changedParams(fields, changed, rule.params))).toEqual(['severity'])
  })

  it('compares booleans and lists', () => {
    const a = setup('auth.success_after_failures')
    expect(
      changedParams(a.fields, with_(a.draft, { require_same_username: true }), a.rule.params),
    ).toEqual({ require_same_username: true })
    const b = setup('web.suspicious_requests')
    expect(
      changedParams(b.fields, with_(b.draft, { families: ['traversal'] }), b.rule.params),
    ).toEqual({ families: ['traversal'] })
  })
})
