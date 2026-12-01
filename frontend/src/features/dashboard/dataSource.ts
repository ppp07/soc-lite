import { createContext, useContext } from 'react'

import type { DashboardDataSource } from '../../api/dashboardSource'
import { createLiveDashboardSource } from '../../api/liveDashboardSource'
// The ONLY place in the app that imports simulated data (enforced by ESLint and a test).
import { createSampleDashboardSource, parseSampleScenario, type SampleScenario } from '../../sample'

/**
 * The dashboard shows REAL data from the backend. Simulated data is used only when a developer
 * asks for it with `?sample=normal|slow|empty|error|flaky` (development builds), and by the test
 * suite, which injects its own sources. A production bundle can never show sample data.
 */
function requestedScenario(): SampleScenario | null {
  if (import.meta.env.MODE === 'test') return 'normal'
  if (!import.meta.env.DEV) return null
  const raw = new URLSearchParams(window.location.search).get('sample')
  return raw === null ? null : parseSampleScenario(raw)
}

let defaultSource: DashboardDataSource | undefined
const getDefaultSource = (): DashboardDataSource => {
  const scenario = requestedScenario()
  if (scenario === null) return (defaultSource ??= createLiveDashboardSource())
  return (defaultSource ??= createSampleDashboardSource({
    scenario,
    // Tests resolve instantly; the app simulates a short network round-trip.
    ...(import.meta.env.MODE === 'test' ? { latencyMs: 0 } : {}),
  }))
}

/** Tests inject their own source through this context. */
export const DashboardSourceContext = createContext<DashboardDataSource | null>(null)

export const useDashboardSource = (): DashboardDataSource =>
  useContext(DashboardSourceContext) ?? getDefaultSource()
