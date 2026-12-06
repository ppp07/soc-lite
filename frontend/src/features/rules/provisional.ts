import type { Rule } from '../../api/schemas/rules'

/**
 * The web rules shipped with Day 13's nginx collector. Their defaults were checked in a lab with
 * synthetic traffic, not against a production site (docs/day13-nginx-lab.md), so they carry a
 * warning wherever they are shown. Identified by the `web.` key prefix, as the backend names them.
 */
export const isProvisional = (rule: Pick<Rule, 'key'>): boolean => rule.key.startsWith('web.')

export const PROVISIONAL_SUMMARY = 'Provisional thresholds'

export const PROVISIONAL_WARNING =
  'The defaults were measured in a lab with synthetic traffic, not on a production site. ' +
  'A crawler or a page with broken links can raise false alerts, and slow or low-volume scans can be missed. ' +
  'Tune them against your own baseline, and watch the alerts after a change.'
