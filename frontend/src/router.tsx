import { lazy } from 'react'
import { Navigate, createBrowserRouter, type RouteObject } from 'react-router'

import AppShell from './layouts/AppShell'
import { RequireAdmin } from './features/auth/RequireAdmin'
import { RequireAnalyst } from './features/auth/RequireAnalyst'
import { RequireAuth } from './features/auth/RequireAuth'
import NotFoundPage from './pages/NotFoundPage'
import RootErrorPage from './pages/RootErrorPage'
import RouteErrorPage from './pages/RouteErrorPage'
import { DEFAULT_PATH, ROUTES, type RouteKey } from './routes'

// Pages are code-split: heavier pages (charts, tables) won't weigh on first load.
const detailPages = {
  login: lazy(() => import('./features/auth/LoginPage')),
  alert: lazy(() => import('./features/alerts/AlertDetailPage')),
  incident: lazy(() => import('./features/incidents/IncidentDetailPage')),
  execution: lazy(() => import('./features/response/ExecutionDetailPage')),
  playbook: lazy(() => import('./features/response/PlaybookDetailPage')),
}

const pages: Record<RouteKey, ReturnType<typeof lazy>> = {
  dashboard: lazy(() => import('./features/dashboard/DashboardPage')),
  alerts: lazy(() => import('./features/alerts/AlertsPage')),
  incidents: lazy(() => import('./features/incidents/IncidentsPage')),
  events: lazy(() => import('./features/events/EventsPage')),
  rules: lazy(() => import('./features/rules/RulesPage')),
  response: lazy(() => import('./features/response/ResponsePage')),
  ml: lazy(() => import('./features/ml/MlPage')),
  sources: lazy(() => import('./features/sources/SourcesPage')),
  audit: lazy(() => import('./features/audit/AuditPage')),
  admin: lazy(() => import('./features/admin/AdminPage')),
}

const allKeys = Object.keys(ROUTES) as RouteKey[]
const isAdminArea = (key: RouteKey): boolean => 'adminArea' in ROUTES[key]
const isAnalystArea = (key: RouteKey): boolean => 'analystArea' in ROUTES[key]
const adminKeys = allKeys.filter(isAdminArea)
const analystKeys = allKeys.filter(isAnalystArea)
const protectedKeys = allKeys.filter((key) => !isAdminArea(key) && !isAnalystArea(key))

export const appRoutes: RouteObject[] = [
  {
    path: '/',
    element: <AppShell />,
    // Failures in the shell itself: a standalone screen, since the shell can't be trusted.
    errorElement: <RootErrorPage />,
    children: [
      {
        // Pathless layout whose error boundary renders inside the shell's <Outlet>, so a
        // crashing page keeps the navigation working.
        errorElement: <RouteErrorPage />,
        children: [
          { path: 'login', element: <detailPages.login /> },
          {
            // Every application page sits behind one guard; there is no per-page sign-in form.
            element: <RequireAuth />,
            children: [
              { index: true, element: <Navigate to={DEFAULT_PATH} replace /> },
              ...protectedKeys.map((key) => {
                const Page = pages[key]
                return { path: ROUTES[key].path.slice(1), element: <Page /> }
              }),
              // Detail pages hang off their list page; nav highlighting follows the prefix.
              { path: 'alerts/:alertId', element: <detailPages.alert /> },
              { path: 'incidents/:incidentId', element: <detailPages.incident /> },
              { path: 'response/executions/:executionId', element: <detailPages.execution /> },
              { path: 'response/playbooks/:playbookId', element: <detailPages.playbook /> },
              {
                element: <RequireAnalyst />,
                children: analystKeys.map((key) => {
                  const Page = pages[key]
                  return { path: ROUTES[key].path.slice(1), element: <Page /> }
                }),
              },
              {
                element: <RequireAdmin />,
                children: adminKeys.map((key) => {
                  const Page = pages[key]
                  return { path: ROUTES[key].path.slice(1), element: <Page /> }
                }),
              },
            ],
          },
          { path: '*', element: <NotFoundPage /> },
        ],
      },
    ],
  },
]

export const createAppRouter = () => createBrowserRouter(appRoutes)
