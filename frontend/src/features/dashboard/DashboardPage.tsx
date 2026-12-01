import { lazy, Suspense } from 'react'

import { RequireAuth } from '../auth/RequireAuth'
import { PageHeader } from '../../components/PageHeader'
import { ROUTES } from '../../routes'
import { useDashboardSource } from './dataSource'
import { ChartCardFallback } from './components/ChartCardFallback'
import { LiveStatus } from './components/LiveStatus'
import { KpiRow } from './components/KpiRow'
import { RankedBarList } from './components/RankedBarList'
import { RecentAlertsTable } from './components/RecentAlertsTable'
import { RecentIncidentsTable } from './components/RecentIncidentsTable'
import { SampleDataBanner } from './components/SampleDataBanner'
import { SeverityDistribution } from './components/SeverityDistribution'
import { SystemStatusCard } from './components/SystemStatusCard'

// Recharts is the heaviest dependency, so the two charts load as their own chunk while the
// figures, tables and lists render immediately.
const EventsAreaChart = lazy(() =>
  import('./components/EventsAreaChart').then((m) => ({ default: m.EventsAreaChart })),
)
const AlertsBySeverityChart = lazy(() =>
  import('./components/AlertsBySeverityChart').then((m) => ({ default: m.AlertsBySeverityChart })),
)

function DashboardContent() {
  const route = ROUTES.dashboard
  return (
    <>
      <PageHeader title={route.title} description={route.summary} />
      <SampleDataBanner />
      <LiveStatus />
      <KpiRow />
      <div className="mt-section grid gap-section xl:grid-cols-12">
        {/* Charts on the left; the composition and the one live check on the right. */}
        <div className="flex min-w-0 flex-col gap-section xl:col-span-8">
          <Suspense
            fallback={
              <ChartCardFallback
                title="Events per hour"
                description="Normalized security events, hour by hour"
              />
            }
          >
            <EventsAreaChart />
          </Suspense>
          <Suspense
            fallback={
              <ChartCardFallback
                title="Alerts per hour"
                description="New alerts, stacked by severity"
              />
            }
          >
            <AlertsBySeverityChart />
          </Suspense>
        </div>
        <div className="flex min-w-0 flex-col gap-section xl:col-span-4">
          <SeverityDistribution />
          <SystemStatusCard />
        </div>
        <div className="min-w-0 xl:col-span-6">
          <RankedBarList
            field="source_ip"
            title="Top source IPs"
            description="By events detected"
            unit="events"
          />
        </div>
        <div className="min-w-0 xl:col-span-6">
          <RankedBarList
            field="user"
            title="Top users"
            description="By events recorded under each username"
            unit="events"
          />
        </div>
        {/* Wide tables get the full width so no column is hidden behind a scroll. */}
        <div className="min-w-0 xl:col-span-12">
          <RecentAlertsTable />
        </div>
        <div className="min-w-0 xl:col-span-12">
          <RecentIncidentsTable />
        </div>
      </div>
    </>
  )
}

/** Real data needs a signed-in user; the simulated dashboard stays open (it holds no real data). */
export default function DashboardPage() {
  const source = useDashboardSource()
  return source.kind === 'live' ? (
    <RequireAuth>
      <DashboardContent />
    </RequireAuth>
  ) : (
    <DashboardContent />
  )
}
