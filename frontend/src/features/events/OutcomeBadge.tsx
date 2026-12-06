import { CircleAlert, CircleCheck, CircleHelp } from 'lucide-react'

import type { EventOutcome } from '../../api/schemas/events'
import { Badge, type BadgeTone } from '../../components/ui/Badge'

const OUTCOME: Record<EventOutcome, { label: string; tone: BadgeTone; Icon: typeof CircleCheck }> =
  {
    success: { label: 'Success', tone: 'ok', Icon: CircleCheck },
    failure: { label: 'Failure', tone: 'coral', Icon: CircleAlert },
    unknown: { label: 'Unknown', tone: 'neutral', Icon: CircleHelp },
  }

/** Text plus an icon plus a tint: the outcome is never conveyed by colour alone. */
export function OutcomeBadge({ outcome }: { outcome: EventOutcome }) {
  const { label, tone, Icon } = OUTCOME[outcome]
  return (
    <Badge tone={tone}>
      <Icon className="size-3.5" aria-hidden="true" />
      {label}
    </Badge>
  )
}
