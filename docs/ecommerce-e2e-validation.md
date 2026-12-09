# E-commerce end-to-end validation (Day 24)

This records a run of the real APORIA storefront against a real SOC-Lite built from this branch. Nothing here is
simulated on the SOC-Lite side: events travel from the browser-driven application, through APORIA's outbox and over HTTP
with a source key, into ingestion, MongoDB, the detection engine, alerts and incident correlation.

## Setup

- SOC-Lite: a throwaway compose project (its own network, volumes and containers) running a backend image built from this
  branch under a separate tag, so the images of any running SOC-Lite are never touched or overwritten. The frontend image
  is only used, read-only, as the proxy. Generated secrets live in a private temporary directory and are never printed.
- Source `aporia-test` with `allowed_apps = aporia-web, aporia-admin` and one ingest key. No other source, no real key.
- APORIA: a production build started by hand with `SOC_LITE_ENV=test`, a throwaway auth secret, the development database
  branch behind APORIA's existing guard, and synthetic accounts that are removed after the run.
- Detection is run on demand through the real `POST /api/v1/detection/run`; incidents through `POST /api/v1/incidents/correlate`.
- Teardown removed only that project (containers, networks, volumes), its image tag, the throwaway Mongo and the
  temporary files; the existing `soc-lite-*` containers, volumes and images were verified untouched afterwards.

## Results

Ten detection scenarios (`tests/journeys/soc-detection-e2e.spec.ts` in APORIA), all passing:

| Scenario | Evidence observed in SOC-Lite |
|---|---|
| Ordinary customer: register, verify, one typo, login, one refused checkout then a successful one | no alert for that account or address |
| 3 refused checkouts | one `ecommerce.checkout_failure_burst`, low, count 3, 3 evidence events |
| 3 more refused checkouts (6 total) | the same alert id grows to medium, count 6; detection run twice, no duplicate |
| APORIA's own repeated-failure flag on the same episode | no `ecommerce.checkout_flagged` alert (one episode, one alert) |
| Two accounts behind one address, 2 refusals each | no alert (4 from the address, 2 per account) |
| Large first order from a brand-new account | one `ecommerce.checkout_flagged`, medium |
| 1, then 3 impossible cart quantities | quiet at 1; `ecommerce.inventory_manipulation` low at 3; cart unchanged |
| 2, then 3 admin-area refusals; 3 other-customer record requests | quiet at 2; `admin_access_abuse` medium and `resource_access_probing` medium at 3; evidence never names the foreign record; one incident groups both alerts |
| 3 refused order-status changes | `ecommerce.order_transition_abuse` low |
| 12 wrong-password sign-ins from one address | 5 refused as 401, the rest 429; `ecommerce.auth_rate_limit_abuse` low and `auth.repeated_failed_login` still fires |
| SOC-Lite stopped, 3 refused checkouts and 3 admin refusals, SOC-Lite restarted, outbox drained | 6 events delivered after recovery, stored once, detected once each (checkout low, admin medium) |
| Privacy scan | 82 stored events, 12 alerts with their detail records, incidents, SOC-Lite log, APORIA log: no email address, password, cookie name, ingest key or cron secret |

The six Day 23 tests were re-run on the same stack and pass: events accepted and searchable, wrong and missing key
rejected (APORIA holds and does not hammer), duplicate delivery stored once, a mixed batch answered `207` with one
accepted and one rejected, downtime without any effect on registration, login or checkout, queued events delivered
exactly once after recovery, health route staff-only without secrets, and no secrets in stored events or logs.

## A defect only this run could find

`ecommerce.checkout_flagged` is meant to ignore APORIA's flags with `reason = repeated_failures`, because the failures
are already detected by `ecommerce.checkout_failure_burst`. In the real pipeline it alerted anyway: the detection scan
reads events with a projection that lists the only `metadata` fields rules may see, and `metadata.reason` was not on the
list. Unit and in-process tests construct events in memory, so they could not see it. The projection now includes
`reason`, and `test_the_storefronts_repeated_failure_flag_is_not_reported_a_second_time` goes through ingest, MongoDB
and detection (it fails without the fix). The end-to-end scenario above is the same check against the real stack.

## Notes

- The Docker VM has about 4 GB, so a single full integration run against one MongoDB container was killed for memory
  repeatedly. The suite was then run in sequential chunks of six files, restarting the throwaway Mongo between them; every file
  passes. (An early confusing result came from two copies of that script restarting the same container at once, not from
  the code.)
- `test_dashboard.py::test_events_series_is_24_zero_filled_hours` failed once at about 06:01 UTC, just after an hour
  boundary, and passed on rerun. It does not involve detection and depends on the wall clock, so it looks like a
  boundary flake; it was not seen again in the clean run.
- The Day 23 test that expects the health route to report the endpoint host now derives it from `SOC_E2E_URL` instead of
  a hard-coded port, so it works on any port.

## Reproduce

Follow `docs/SOC-LITE-LOCAL.md` and `docs/DAY-24-DETECTION-VALIDATION.md` in the APORIA repository: build the backend
image from this branch under its own tag, start a separate compose project with a compose override naming that tag, create
the admin, source and key, start APORIA on port 3100, then run
`pnpm exec playwright test --project=journeys soc-detection-e2e soc-e2e.spec` with the `SOC_E2E_*` variables set.
