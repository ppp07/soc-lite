# Frontend & SOC Dashboard Design

> Status: **implemented through build-log Day 11**: shell, routing, design system, API client,
> sign-in with silent refresh, live Dashboard, Alerts, Incidents and ML pages, and the SSE hook.
> Events, Rules, Response, Audit and Administration are placeholders (planned Days 14 and 17). See
> [Current state and limitations](#current-state-and-limitations).

## Goals

A professional SOC console an analyst can work in all day: dense but readable, with
severity always obvious at a glance.

## Stack

React 19, TypeScript (strict), Vite, Tailwind CSS 4, React Router, TanStack Query, Zod,
Recharts, lucide-react icons. Tests: Vitest, Testing Library, MSW (jsdom).

## Current state and limitations

| Area | State |
|---|---|
| Application shell, routing, design system, base UI components | Implemented |
| API client (`request()`, typed errors, Zod validation, React Query) | Implemented |
| `GET /api/v1/health` | Real backend call, shown as the dashboard's "System status" card (one of several live integrations: auth, dashboard, alerts, incidents, ML and the SSE stream) |
| Dashboard analytics (KPIs, charts, top-N, recent alerts/incidents) | **Live** by default: `/dashboard/*` aggregation endpoints plus the alert/incident lists, behind the `DashboardDataSource` seam. Requires sign-in. Simulated data only with `?sample=` in a development build (and in tests); it is always labelled "Sample data" |
| Dashboard metrics the backend cannot support | Shown as unavailable, never estimated: **MTTR** is "Unavailable" when no incident was resolved in the window; open-alert/open-incident figures carry no "vs prior 24 h" because open-state history is not stored. Alerts rated `info` are not shown in the dashboard's four-severity charts/tables; the UI says so (a note under the severity breakdown with the count, and footnotes on the chart and the alerts table). The recent tables are labelled by what the backend sorts on: creation time ("Most recently created") |
| **Alerts** (`/alerts`, `/alerts/:id`) and **Incidents** (`/incidents`, `/incidents/:id`) | **Live** (Day 7): real `/alerts`, `/incidents`, workflow, notes and history endpoints; no sample data |
| Sign-in and session | **One `/login` page** (inside the shell, card centred in the main area, responsive) and **one route guard** (`RequireAuth` layout route) for every application page; no per-page sign-in forms. Signed-out visitors are redirected to `/login`; after sign-in they return to the originally requested path, which travels in router state and is validated (`safeReturnPath`: same-origin paths only, never `/login`), so it cannot become an open redirect. Signed-in users opening `/login` go to the dashboard. `RequireAdmin` guards `/admin` and `/audit` (non-admins see "Access denied"; the API enforces roles regardless). The sidebar lists the admin areas, and the "Govern" group, for admins only; this is convenience, not access control. Not-found stays public. While a reload is resolved against the refresh cookie the guard shows a loading state, never a login flash. Access token in **memory only**; a reload restores the session from the HttpOnly refresh cookie (`POST /auth/refresh`); renewal happens at 80% of the token's life and, once, on a 401 (single-flight, request replayed); sign-out revokes the token family server-side. **Failure handling is bounded and distinguishes causes:** a definite 401/403 from the server ends the session; offline, timeout, 5xx, 429 or repeated cross-tab conflicts are *transient* (3 attempts, growing pauses) and never sign the user out. The scheduled renewal retries after 10, 20, 40, 80 and 160 s and then stops (the next 401 or the browser coming online tries again); a reload that cannot reach the server shows "Can't reach the server" with a retry, not the sign-in form; the live stream gives up after 12 consecutive failures and restarts when the browser is back online. See [ADR-0011](adr/0011-refresh-token-implementation.md) |
| **ML** (`/ml`) | **Live** (Day 9): model status, run and feedback controls against the `/ml/*` endpoints (`MlPage`, advisory results only; evaluation figures are synthetic) |
| Events, Rules, Response, Audit, Administration | **Placeholders** with no functionality (`PlaceholderPage`), although the events, rules, users, API-key and source APIs exist. Audit has no read API yet. Planned: Events, Rules, Audit and Admin on Day 14; Response on Day 17 |
| Authorization | UI hides controls the role cannot use (viewers read-only; only admins reopen closed incidents); the API is the authority; admin areas are labelled only |
| Realtime | **Polling + SSE invalidation** ([ADR-0012](adr/0012-realtime-sse-invalidation.md)): the dashboard polls every 30 s and alert/incident lists every 60 s as a floor; the stream pushes invalidation hints (never data) so views refetch at once. No WebSockets |
| MITRE heatmap, live feed, time-range selection | Not implemented (planned) |
| Topbar search and time-range controls | Disabled placeholders |
| Known issue (since Day 4) | Vite inlines the smallest font subset as a `data:` URI, which the nginx CSP (`font-src 'self'`) blocks: one console error and that subset falls back to the system font. Fix by allowing `data:` in `font-src` or setting `build.assetsInlineLimit: 0`; not changed on Day 7 |
| Docker image | Yes (nginx, SPA fallback, same-origin `/api` proxy); hosted production deployment and TLS: not yet |

## Architecture

```
src/
  routes.ts      single route table: nav, placeholder pages and router all derive from it
  router.tsx     React Router (lazy pages, error boundaries, 404)
  layouts/       AppShell, sidebar, mobile drawer, topbar, skip link
  components/    PageHeader, EmptyState, LoadingState, ... and ui/ (Button, Card, Badge,
                 SeverityBadge, StatusBadge, StatTile, Table, Skeleton, ErrorState, SampleDataBadge)
  features/      one folder per area (live/ holds the SSE runner and topic invalidation)
  api/           config, http (request), errors, problem, queryClient, queryKeys,
                 session (memory token + single-flight refresh), auth, stream (SSE client),
                 health + useHealth, dashboardSource (interface), liveDashboardSource, schemas/ (Zod)
  sample/        seeded simulated dataset and DashboardDataSource implementation
  theme/         design tokens, fonts, base styles, severity metadata
  hooks/ lib/ pages/ test/
```

### Routing

`src/routes.ts` is the single source of truth for the nine routes (`/dashboard`, `/alerts`,
`/incidents`, `/events`, `/rules`, `/response`, `/ml`, `/audit`, `/admin`). `/` redirects to
`/dashboard`; unknown paths render a 404 inside the shell. Pages are code-split with
`React.lazy`. A route error boundary renders inside the shell so navigation survives a
crashing page; a separate root boundary covers the shell itself. The shell provides a skip
link, a sidebar (a drawer on small screens) and a topbar; page titles update
`document.title`.

### Design system

Light, editorial theme (warm ivory surfaces, teal accent). Tokens are defined once in
`src/theme/tokens.css` in two layers: raw reference scales (`--ref-*`, not exposed as
Tailwind utilities) and semantic tokens (`bg-surface`, `text-text-muted`, `bg-sev-high-soft`, …)
that components use. The default Tailwind palette is removed, so raw colours such as
`bg-red-500` cannot be used. Fonts are self-hosted via Fontsource (Fraunces for headings and
KPI numerals, Inter for UI text, JetBrains Mono for IPs, timestamps and IDs); there is no
external font CDN.

| Token group | Purpose |
|---|---|
| `bg` / `surface` / `surface-raised` / `surface-sunken` | page, cards, popovers, table headers |
| `border` / `border-strong` / `border-control` | separators, emphasis, input outlines (≥ 3:1) |
| `text` / `text-muted` / `text-subtle` | content hierarchy |
| `accent`, `focus` | interactive elements, focus rings (teal) |
| `coral` | editorial highlight only; never means severity |
| `sev-critical` / `high` / `medium` / `low` / `info` (+ `-soft`, `-ink`) | severity |
| `status-ok` / `warning` / `danger` / `info` | status |
| `chart-*` | chart grid and axes |

Accessibility rules, enforced where noted:

- Severity is never shown by colour alone: badges carry a label and a distinct shape.
- Text and UI contrast against WCAG AA is asserted in `tokens.contrast.test.ts`.
- All interactive elements are keyboard reachable with visible focus rings; `eslint-plugin-jsx-a11y` is on.
- Charts have tooltips and a legend/table fallback.
- `prefers-reduced-motion` is respected.
- `dangerouslySetInnerHTML` is forbidden by ESLint: log content is attacker-controlled and
  is always rendered as text.

### API client

All HTTP goes through `request(path, { schema })` in `src/api/http.ts`:

- The base URL comes from `VITE_API_BASE_URL` (default `/api/v1`), validated with Zod.
- Every response is parsed with a Zod schema; the TypeScript type is what the schema proves.
- Failures are always an `ApiError` with a stable `kind`: `network`, `timeout`, `aborted`,
  `http`, `problem` (RFC 7807 body, including the request ID) or `parse`.
- 10 s default timeout, caller cancellation via `AbortSignal`, response bodies never logged.
- Supports `GET`/`POST`/`PUT`/`PATCH`/`DELETE`, JSON bodies and repeated query parameters.
- This is the single place the bearer token (`src/api/session.ts`, memory only) is attached. A
  `401` on a request that carried a token signs the user out and clears the query cache, but only if that token is still the current one (a late 401 for a previous session is ignored); a
  `401` from the sign-in call itself (bad credentials) does not. `auth: false` opts a call out
  (sign-in, health).
- Live contracts for alerts/incidents are in `src/api/schemas/workflow.ts` and the calls in
  `src/api/workflow.ts`. The provisional dashboard schemas (`alerts.ts`, `incidents.ts`) are
  unchanged and are used only by the sample dashboard.

### React Query

`QueryProvider` supplies one `QueryClient`: 30 s `staleTime`, 5 min `gcTime`, refetch on
focus and reconnect. Only transient failures are retried (network, timeout, HTTP 408, 429
and 5xx; max 2, exponential back-off with jitter); other 4xx responses and invalid data are
never retried; mutations never retry. Query keys are
built only in `src/api/queryKeys.ts`, and keys for data that can come from more than one
source include the source (`sample` or `live`), so cached sample data can never be served
as live data.

### Zod validation

Zod validates the API config and every API response. Schemas live in `src/api/schemas/`
(`common`, `dashboard`, `alerts`, `incidents`) and `health.ts`. Only the **health** schema
mirrors a real backend response; the others are provisional (see below).

### Sample data and the dashboard

The dashboard reads through a `DashboardDataSource` interface
(`src/api/dashboardSource.ts`). The only implementation is `src/sample`: a seeded,
deterministic simulated day of events, alerts and incidents. There is deliberately no live
implementation yet; it will be added behind the same interface when the backend endpoints
exist (Days 19–24), without changing the dashboard.

- Everything derived from it is labelled "Sample data" (a banner and per-card badges).
- Only `features/dashboard/dataSource.ts` may import `src/sample`; ESLint and
  `architecture.test.ts` enforce this and also forbid `src/api` from importing it.
- In development and test builds, `?sample=slow|empty|error|flaky` exercises loading, empty,
  error and retry states. Production bundles ignore it.
- The dashboard contains: KPI tiles, events-per-hour and alerts-per-hour charts, alerts by
  severity, top source IPs, top users, recent alerts, recent incidents, and the live
  "System status" card (the real `GET /api/v1/health` call).

### Alerts and incidents (Day 7)

- `features/alerts`, `features/incidents`, shared pieces in `features/workflow` (filters,
  cursor pager, assignee control, notes, activity list, list/loading/error/empty state) and
  `features/auth` (provider, sign-in form, `RequireAuth`).
- Filters (status, severity, assignee, date range) live in the URL (untrusted text: status, severity and assignee must be values the API accepts and dates real `yyyy-mm-dd` days between 1970 and 9998; anything else, or a reversed range, is ignored rather than breaking the page), so a filtered list can be
  bookmarked and survives Back. Pagination is cursor-based (Previous/Next); the page resets
  when a filter changes.
- Alerts list: row selection (analysts and admins) lets one or more unlinked alerts become an
  incident. The selection belongs to one page of one filtered list and drops alerts that leave
  the page or get linked elsewhere. Alert details: summary, MITRE mapping, evidence events, and an investigation panel
  (acknowledge, assign, change status, close with a reason, reopen, note) plus history.
- Incident details: summary, resolution and closure, linked alerts (unlink), a status form that
  offers only valid next states and asks for resolution details, a closure note or a reopen
  reason, priority, assignee, notes and the timeline.
- Results of an action appear in a persistent status region (not inside the form), because a
  form can change shape when the status changes.
- All server text (event descriptions, notes) is rendered as text; there is no
  `dangerouslySetInnerHTML` (ESLint forbids it), and tests assert markup is shown literally.
- The topbar shows the signed-in user and a sign-out button, and drops the global "Sample data"
  label on live pages.
- Layout: tables scroll horizontally inside a labelled, focusable region on narrow screens
  (first column sticky); detail pages stack to one column below `lg`.

## Planned layout and pages

The sections below describe the **target** design; most of it is not yet implemented.
Only the shell and the dashboard subset listed above exist.

### Target layout

```
┌───────────────────────────────────────────────────────────────────────┐
│ ▣ SOC-Lite   [time range ▾]   [search]          ● Live      user ▾    │
├─────────┬─────────────────────────────────────────────────────────────┤
│ Dash    │ [Events/min] [Open alerts] [Critical] [Incidents] [MTTR]    │
│ Alerts  │ ┌─ Events & alerts over time ─────────┐ ┌─ By severity ───┐ │
│ Incid.  │ │ (area chart)                        │ │ (donut)         │ │
│ Events  │ └─────────────────────────────────────┘ └─────────────────┘ │
│ Rules   │ ┌─ MITRE ATT&CK heatmap ──────────────┐ ┌─ Live feed ─────┐ │
│ Resp.   │ │ tactics × techniques                │ │ ● CRIT brute…   │ │
│ ML      │ └─────────────────────────────────────┘ │ ● HIGH spray…   │ │
│ Audit   │ ┌─ Top source IPs ┐ ┌─ Top users ─────┐ │ ● MED  login…   │ │
│ Admin   │ └─────────────────┘ └─────────────────┘ └─────────────────┘ │
└─────────┴─────────────────────────────────────────────────────────────┘
```

- **Responsive:** 12-column grid on desktop; cards stack on tablets; the sidebar collapses
  into a drawer on mobile (implemented for the shell and dashboard).
- **Live updates (live feed panel: planned):** the target is a feed with a pause toggle and a "new items" indicator,
  so content doesn't jump while the analyst is reading.
- **Interactivity:** clicking a chart segment (severity, IP, technique) navigates to a
  pre-filtered list; time range is shared across the dashboard via URL query params.

### Target pages

| Page | Key elements |
|---|---|
| Dashboard | KPI tiles, time series, severity breakdown, top-N (live); MITRE heatmap and live feed planned |
| Alerts | filterable table, detail page with evidence, MITRE badges and history (live, Day 7); multi-select to create an incident from several alerts exists; bulk workflow actions (acknowledge, assign, status for many alerts) are planned |
| Incidents | list + detail with timeline and linked alerts (live, Day 7); response actions and MTTA/MTTR planned |
| Events | search with filters (planned, Day 14; the events API exists). Raw/normalized toggle depends on collectors |
| Rules | enable/disable, thresholds, MITRE mapping (admin edit) |
| Response | playbooks, pending approvals, action history, simulated blocklist (clearly labelled *Simulated*) |
| ML | model status, run, feedback (live, Day 9); model versions and train/activate controls not built |
| Audit | admin-only searchable audit log |
| Admin | users, roles, API keys |

## Testing

Vitest + Testing Library for components and hooks; MSW to mock the API. Implemented:
route table and shell, UI components and severity accessibility, design-token contrast,
API client and error handling, query client retry policy and keys, health call, sample
dataset and metrics, dashboard states, and architecture rules, plus (Day 7) the auth-aware API
client, sign-in, and the alerts/incidents pages against MSW (filters, pagination, empty/error/
retry states, required resolution details, role-based controls, literal rendering of untrusted
text). Silent refresh and stream reconnection are implemented (see above).

Run the checks with the commands in the [developer guide](development.md#frontend-quick-start).
