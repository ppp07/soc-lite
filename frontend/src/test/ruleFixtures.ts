import { HttpResponse, http } from 'msw'

import { ruleListSchema, type Rule } from '../api/schemas/rules'
import { server } from './server'
import raw from './ruleFixtures.json'

/**
 * The real rules as the backend serves them with nothing changed (13 rules, their real
 * `params_schema`). Regenerate with the snippet in docs/day14-operator-visibility.md when the
 * backend's rules change; `rules.contract.test.ts` and `paramSchema.test.ts` then show what moved.
 */
export const RULES: Rule[] = ruleListSchema.parse(raw).items

export const ruleByKey = (key: string): Rule => {
  const rule = RULES.find((r) => r.key === key)
  if (!rule) throw new Error(`no fixture rule ${key}`)
  return structuredClone(rule)
}

export const WEB_KEYS = ['web.suspicious_requests', 'web.not_found_scan', 'web.server_errors']

/** Serve GET /rules from a mutable list; returns it so a test can read what PATCH changed. */
export function serveRules(rules: Rule[] = structuredClone(RULES)): Rule[] {
  server.use(http.get('*/api/v1/rules', () => HttpResponse.json({ items: rules })))
  return rules
}

export interface PatchCall {
  key: string
  body: { enabled?: boolean; params?: Record<string, unknown> }
}

/**
 * Serve PATCH /rules/{key} like the backend: merge, then answer with the rule. `refuse` answers
 * with a problem+json instead.
 */
export function servePatch(
  rules: Rule[],
  options: { refuse?: { status: number; detail: string } } = {},
): PatchCall[] {
  const calls: PatchCall[] = []
  server.use(
    http.patch('*/api/v1/rules/:key', async ({ request, params }) => {
      const key = String(params['key'])
      const body = (await request.json()) as PatchCall['body']
      calls.push({ key, body })
      if (options.refuse) {
        return HttpResponse.json(
          {
            type: 'about:blank',
            title: 'Unprocessable Content',
            status: options.refuse.status,
            detail: options.refuse.detail,
          },
          { status: options.refuse.status },
        )
      }
      const rule = rules.find((r) => r.key === key)
      if (!rule) return HttpResponse.json({ title: 'Not Found', status: 404 }, { status: 404 })
      if (body.enabled !== undefined) rule.enabled = body.enabled
      if (body.params) rule.params = { ...rule.params, ...body.params }
      rule.updated_at = '2026-12-06T12:00:00Z'
      return HttpResponse.json(rule)
    }),
  )
  return calls
}
