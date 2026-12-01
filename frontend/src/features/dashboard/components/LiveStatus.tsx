import { Circle } from 'lucide-react'

import { useLiveStatus } from '../../live/liveStatus'
import { useDashboardSource } from '../dataSource'

const POLL_SECONDS = 30

/** Says, in words, how fresh the live figures are. Status is never colour alone. */
export function LiveStatus() {
  const source = useDashboardSource()
  const state = useLiveStatus()
  if (source.kind !== 'live') return null
  const text =
    state === 'live'
      ? 'Live: figures update as new events and alerts arrive.'
      : `Refreshing every ${POLL_SECONDS} seconds${state === 'stopped' ? '' : ' while reconnecting for instant updates'}.`
  return (
    <p role="status" className="mb-section flex items-center gap-2 text-sm text-text-muted">
      <Circle
        className={`size-3 ${state === 'live' ? 'fill-current text-sev-info' : 'text-text-subtle'}`}
        aria-hidden="true"
      />
      {text}
    </p>
  )
}
