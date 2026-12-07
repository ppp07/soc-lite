import { FlaskConical } from 'lucide-react'

import { Badge } from '../../components/ui/Badge'

/** Marks anything produced by the response engine. Always visible, never colour-only. */
export function SimulatedBadge({ label = 'Simulated' }: { label?: string }) {
  return (
    <Badge tone="accent" title="Nothing real was changed">
      <FlaskConical className="size-3.5" aria-hidden="true" />
      {label}
    </Badge>
  )
}

/** The standing statement of the safety boundary (ADR-0003, ADR-0019). */
export function SimulationBanner() {
  return (
    <div
      role="note"
      className="mb-section flex items-start gap-3 rounded-md border border-border bg-accent-soft p-4 text-sm text-accent-ink"
    >
      <FlaskConical className="mt-0.5 size-5 shrink-0" aria-hidden="true" />
      <p>
        <strong>Simulation only.</strong> Playbooks run entirely inside SOC-Lite. They never change
        a firewall, disable an account, isolate a machine or send a message; each step records what
        it <em>would</em> do.
      </p>
    </div>
  )
}
