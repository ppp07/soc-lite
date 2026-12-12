# Day 30 evidence index

31 evidence files in total: 12 top-level screenshots, 13 in `final-demo/` and 6 in `lifecycle-suite/` (this
index is the 32nd file). Each is listed below.

All files here were produced on 2026-12-12 by running the real system. Nothing was edited or composed by
hand. Screenshots are 1440 px wide full-page captures (the two phone views are 390 px). Hosts, users and
addresses are lab values (`172.24.0.3` is a throwaway container; `d30admin`, `labadmin`, `demo` are lab
accounts). No credentials, API keys or tokens appear in any file (checked by gitleaks and by searching for
every generated secret).

Stacks used (separate Docker Compose projects, each with its own volumes; the user's own `soc-lite-*` stack
was never touched):

| Project | Port | Used for |
|---|---|---|
| `soclite-d30` | 18100 | Phase 3 demonstration, collector, browser checks, `final-demo` |
| `soclite-d30b` | 18101 | APORIA attack simulation |
| `soclite-d30c` | 18101 | One incident-lifecycle run that failed scenario W (see below) |
| `soclite-d30d` | 18103 | The incident-lifecycle run that passed 18 of 18 |

## Real SOC-Lite stack, captured by the Phase 3 browser run (`soclite-d30`)

| File | What it shows |
|---|---|
| `01-login.png` | Login page (unauthenticated `/dashboard` redirected here) |
| `02-incidents-empty.png` | Incidents page on the fresh stack, before any data |
| `03-dashboard-fresh.png` | Dashboard on the fresh stack, before any data |
| `10-events-with-collector-and-aporia.png` | Events from the Linux/nginx collector (172.24.0.3) and from APORIA |
| `11-alerts.png` | Seven alerts: four from the collector, three from APORIA |
| `12-alert-detail-success-after-failures.png` | `auth.success_after_failures`: login after 12 real SSH failures |
| `13-incidents-list.png` | INC-0001 (APORIA) and INC-0002 (collector) |
| `14-incident-INC-0002-investigating.png` | Automatic grouping of four alerts, correlation reasons, timeline with assignment, status change and note |
| `15-sources.png` | Ingestion sources: APORIA and the collector |
| `16-rules.png` | The 22 detection rules and their state |
| `17-incident-INC-0002-closed.png` | INC-0002 after open, investigating, contained, resolved, closed |
| `18-dashboard-final.png` | Dashboard: 69 events, 7 open alerts, 1 open incident, mean time to resolve 1 min |

## `final-demo/` (13 files): the APORIA `final-demo` spec against `soclite-d30` (real stack, 4 of 4 passed)

Produced by APORIA's unmodified spec; the files are copies. The same spec overwrites APORIA's own
`docs/final-evidence/`, which was restored with `git checkout` so APORIA is unchanged. The spec's numbering
has no file 10.

| File | What it shows |
|---|---|
| `final-demo/01-aporia-storefront.png` | The APORIA storefront (the event producer) |
| `final-demo/02-soc-lite-events-feed.png` | A real storefront event arriving in the SOC-Lite events feed |
| `final-demo/03-alerts.png` | Alerts from the mixed attack |
| `final-demo/04-alert-detail.png` | One alert in detail |
| `final-demo/05-incident-list.png` | The incident list |
| `final-demo/06-incident-detail-investigating.png` | Incident detail while investigating |
| `final-demo/07-incident-lifecycle-closed.png` | The incident after the lifecycle, closed |
| `final-demo/08-incident-reopened-timeline.png` | The incident reopened, with its timeline |
| `final-demo/09-dashboard.png` | The dashboard agreeing with the API |
| `final-demo/11-events-empty-state.png` | The events page empty state |
| `final-demo/12-events-source-and-time-filter.png` | The events page with source and time filters |
| `final-demo/13-phone-dashboard.png` | The dashboard on a phone-sized screen |
| `final-demo/demo-results.json` | The spec's recorded results (integration, mixed attack, lifecycle, dashboard) |

## `lifecycle-suite/` (6 files): APORIA `test:incidents` on a fresh stack (`soclite-d30d`, 18 of 18 passed)

These are the six screenshots written by that run. The suite also writes a results summary and a JSON file, but
those are produced by a separate step that was not re-run, so they are deliberately **not** included (an older
copy would carry a Day 26 timestamp).

| File | What it shows |
|---|---|
| `lifecycle-suite/02-incidents-list.png` | The incident list |
| `lifecycle-suite/03-incident-detail-investigating.png` | Incident detail while investigating |
| `lifecycle-suite/04-incident-detail-after-lifecycle.png` | Incident detail after the lifecycle |
| `lifecycle-suite/05-phone-incident-list.png` | The incident list on a phone-sized screen |
| `lifecycle-suite/06-phone-incident-detail-long-history.png` | Incident detail with a long history on a phone-sized screen |
| `lifecycle-suite/07-incidents-empty-filter.png` | The incident list with a filter that matches nothing |

## Not evidence of the real stack (mock-based)

| Suite | Why it is mock-based |
|---|---|
| APORIA `test:soc` (6) | Events go to a mock receiver on port 18991, not to SOC-Lite. It proves what APORIA sends. |
| APORIA `test:journeys` (57 passed, 63 skipped) and `test:e2e` (127 passed, 5 skipped) | Storefront suites; the skipped lab suites are run separately against a real stack. |
| Backend, collector contract and frontend suites | Use a throwaway MongoDB or mocks; see the Phase 4 report. |

## Notes on failures seen while collecting this evidence

- APORIA `test:attack`: the 18 simulation scenarios pass; the analyst-UI spec runs first, before the
  simulation has created data, and fails; run alone afterwards it passes.
- APORIA `test:incidents`: scenario W failed on a fresh stack (`soclite-d30c`) and passed on the next fresh
  stack (`soclite-d30d`). The captured failure on Day 29 was one UI check that reads the page before the
  separately loaded timeline arrives. The failure detail of the `soclite-d30c` run was not saved.
