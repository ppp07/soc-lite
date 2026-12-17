import {
  Activity,
  BellRing,
  BrainCircuit,
  ClipboardList,
  LayoutDashboard,
  Server,
  ShieldAlert,
  SlidersHorizontal,
  UsersRound,
  Workflow,
  type LucideIcon,
} from 'lucide-react'

export const APP_NAME = 'SOC-Lite'

export const NAV_GROUPS = ['Monitor', 'Respond', 'Govern'] as const
export type NavGroup = (typeof NAV_GROUPS)[number]

export interface RouteMeta {
  readonly path: string
  /** Page title: nav label, <h1> and document title. */
  readonly title: string
  readonly summary: string
  /** When the real page lands, from docs/roadmap.md. */
  readonly planned: string
  readonly icon: LucideIcon
  readonly group: NavGroup
  /** Administrative area: the router puts it behind the admin-only guard (the API enforces it too). */
  readonly adminArea?: true
  /** Analyst-and-above area (the API refuses viewers): behind the analyst guard, hidden from viewers. */
  readonly analystArea?: true
}

/** Single source of truth for navigation, placeholder pages and the router. */
export const ROUTES = {
  dashboard: {
    path: '/dashboard',
    title: 'Dashboard',
    summary: 'Security posture at a glance.',
    planned: 'Live dashboard analytics are planned for Days 23–24.',
    icon: LayoutDashboard,
    group: 'Monitor',
  },
  alerts: {
    path: '/alerts',
    title: 'Alerts',
    summary: 'Triage, assign and resolve detections.',
    planned: 'Alert investigation workflow shipped on Day 7.',
    icon: BellRing,
    group: 'Monitor',
  },
  incidents: {
    path: '/incidents',
    title: 'Incidents',
    summary: 'Grouped alerts with a timeline and response history.',
    planned: 'Incident management shipped on Day 7.',
    icon: ShieldAlert,
    group: 'Monitor',
  },
  events: {
    path: '/events',
    title: 'Events',
    summary: 'Search normalized security events.',
    planned: 'Event search shipped on Day 14.',
    icon: Activity,
    group: 'Monitor',
  },
  rules: {
    path: '/rules',
    title: 'Rules',
    summary: 'Detection rules and their MITRE ATT&CK mapping.',
    planned: 'Rule management shipped on Day 14.',
    icon: SlidersHorizontal,
    group: 'Respond',
  },
  response: {
    path: '/response',
    title: 'Response',
    summary: 'Simulated playbooks, approvals and action history.',
    planned: 'Simulated response playbooks shipped on Day 17.',
    icon: Workflow,
    group: 'Respond',
  },
  ml: {
    path: '/ml',
    title: 'ML',
    summary: 'Anomaly-detection models and their metrics.',
    planned: 'ML anomaly detection shipped on Day 9.',
    icon: BrainCircuit,
    group: 'Respond',
  },
  sources: {
    path: '/sources',
    title: 'Sources',
    summary: 'Log sources, their allowed applications, health and API keys.',
    planned: 'Source management shipped on Day 14.',
    icon: Server,
    group: 'Govern',
    analystArea: true,
  },
  audit: {
    path: '/audit',
    title: 'Audit',
    summary: 'Append-only record of security-relevant actions.',
    planned: 'The audit log view shipped on Day 14.',
    icon: ClipboardList,
    group: 'Govern',
    adminArea: true,
  },
  admin: {
    path: '/admin',
    title: 'Administration',
    summary: 'Users, roles and API keys.',
    planned: 'Administration follows authentication and user management (Days 6–8).',
    icon: UsersRound,
    group: 'Govern',
    adminArea: true,
  },
} as const satisfies Record<string, RouteMeta>

export type RouteKey = keyof typeof ROUTES

export const NAV_ITEMS: readonly (RouteMeta & { readonly key: RouteKey })[] = (
  Object.keys(ROUTES) as RouteKey[]
).map((key) => ({ key, ...ROUTES[key] }))

export const DEFAULT_PATH = ROUTES.dashboard.path
export const ADMIN_PATH = ROUTES.admin.path

/** Where a freshly signed-in user starts, by the role the SERVER reported. Administrators open Administration. */
export const landingPathFor = (role: string): string =>
  role === 'admin' ? ADMIN_PATH : DEFAULT_PATH

export function formatDocumentTitle(title: string): string {
  return `${title} · ${APP_NAME}`
}
