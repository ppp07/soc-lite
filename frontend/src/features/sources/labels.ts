import type { SOURCE_KINDS } from '../../api/schemas/sources'

export const KIND_LABEL: Record<(typeof SOURCE_KINDS)[number], string> = {
  generic_http: 'Generic HTTP sender',
  agent: 'Agent',
  syslog_forwarder: 'Syslog forwarder',
  webhook: 'Webhook sender',
  other: 'Other',
}
