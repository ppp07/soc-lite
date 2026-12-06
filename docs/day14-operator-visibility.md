# Day 14: endpoint compatibility, event query cost and Stage 1 results

Companion to [ADR-0016](adr/0016-operator-visibility.md). Method: the backend's OpenAPI document was
generated in-process (`create_app().openapi()`, no database, nothing started) and the response models,
route dependencies and `frontend/src/api/schemas/*` were read side by side at `c07c301`. Nothing was run
against MongoDB in Stage 0. Stage 1 added the measurements below, taken on a disposable MongoDB.

## Endpoint inventory for the five pages

| Page | Endpoint | Min. role | Response model | Paginated |
|---|---|---|---|---|
| Events | `GET /events`, `GET /events/{id}` | viewer | `EventPage`, `EventDetail` (adds `raw`) | cursor (`next_cursor`) |
| Rules | `GET /rules`, `GET /rules/{key}` | viewer | `RuleList`, `RuleOut` | no |
| Rules | `PATCH /rules/{key}` | admin | `RuleOut` (body: `enabled`, `params`) | n/a |
| Sources | `GET /sources`, `GET /sources/{id}` | **analyst** | `SourceList`, `SourceDetail` (adds `keys`) | no |
| Sources | `POST /sources`, `PATCH /sources/{id}` | admin | `SourceOut` | n/a |
| Sources | `POST /sources/{id}/keys`, `.../keys/{key_id}/rotate` | admin | `ApiKeyCreated` (`Cache-Control: no-store`) | n/a |
| Admin | `GET /users`, `GET /users/{id}`, `POST /users`, `PATCH /users/{id}` | admin | `UserList`, `UserPublic` | no |
| Admin | `GET /api-keys`, `POST /api-keys`, `DELETE /api-keys/{id}` | admin | `ApiKeyList`, `ApiKeyCreated`, 204 | no |
| (pickers) | `GET /users/assignable` | analyst | `AssigneeList` | no |
| Audit | `GET /audit` | admin | **does not exist** | n/a |

## Findings

Severity: **B** blocks a page until handled, **S** needs a decision or schema work in the stage that owns
the page, **N** note.

| # | Sev | Finding | Handling |
|---|---|---|---|
| 1 | S | **The frontend has no Zod schemas for events, sources, rules, users or API keys.** `src/api/schemas` holds alerts, incidents, dashboard, workflow and common only, so there is nothing that *mismatches*; the schemas have to be written. | Write them from the OpenAPI models above. Add a contract guard (see Stage 1 sequence) so a backend field change fails a test instead of the browser. |
| 2 | B | **`severitySchema` rejects `info`.** It is `critical, high, medium, low`; `EventOut.severity` is `info, low, medium, high, critical`, and `info` events exist (successful requests, other informational lines). A Zod parse of an events page would throw. The theme (`theme/severity.ts`, `SeverityBadge`) already has `info`. | Events gets its own five-value `eventSeveritySchema`; do not widen the alert schema. |
| 3 | N | `mitreRefSchema` expects `{tactic_id, tactic, technique_id, technique, subtechnique_id?}`. Backend `MitreMapping` is `{tactic_id, tactic, technique_id, technique, explanation}`: no `subtechnique_id` (sub-techniques are inside `technique_id`, e.g. `T1595.003`) and an extra `explanation`. Zod object schemas strip unknown keys, so alerts parse, but the Rules page needs `explanation`. | A rule-specific MITRE schema that includes `explanation`; leave the alert one alone. |
| 4 | N | **Datetimes are compatible.** The backend emits UTC with a `Z` suffix and microseconds (`2026-12-06T13:34:41.044754Z`, driver is `tz_aware`), which `z.iso.datetime()` accepts. Offsets such as `+00:00` would be rejected, but are not produced. | None. Add a test with a real backend-shaped fixture. |
| 5 | N | **`next_cursor` is compatible.** `EventPage.next_cursor` is optional in the OpenAPI (not in `required`) but success bodies are not `exclude_none` (that is applied only to error bodies), so `null` is emitted and `page()`'s `.nullable()` matches. | None. |
| 6 | S | **Sources, users, rules and API keys are not paginated** (`{items}` only, no `next_cursor`) and have no `limit`. `page()` must not be reused; the lists are unbounded. Fine at lab scale (tens of items). | Separate `list()` helper in the schemas. Record the unbounded size as a known limit; pagination is not needed for Day 14. |
| 7 | B | **Rule parameters carry no bounds.** `RuleOut.params` and `default_params` are `dict[str, Any]`; limits (e.g. `min_distinct_paths` 2 to `MAX_DISTINCT_PATHS`, `window_seconds`, `families` min 1) live only in each rule's pydantic `params_model`. A form cannot be built or validated from the current response. | Additive `params_schema` (JSON Schema from `params_model.model_json_schema()`) on `RuleOut`; the form is generated from it; the server stays the validator (ADR-0016 §5). |
| 8 | S | **Role mismatch for Sources.** `GET /sources` is **analyst and above**, so a viewer gets `403`; the existing nav groups Events and Rules for everyone but there is no Sources route at all. `RequireAdmin` is the only role guard in the router. | New `/sources` route with an analyst-or-above guard; a viewer never sees the entry (API still enforces). |
| 9 | N | `SourceKind` is `generic_http, agent, syslog_forwarder, webhook, other`: descriptive labels only. There is **no `nginx` or `linux_auth` kind**; the Day 12 and 13 collectors register as `generic_http` or `agent`. `syslog_forwarder` corresponds to nothing built. | The Sources page must not imply a kind means an integration. Show `allowed_apps` (the real control, e.g. `nginx`) prominently. |
| 10 | S | **No source-scoped revoke.** Revoking a key is `DELETE /api-keys/{id}` (admin), including keys bound to a source. `SourceDetail.keys` lists them (revoked ones too). Rotation sets `expires_at` on the old key. | The Sources page revokes through `/api-keys/{id}`. No backend change needed. |
| 11 | S | **No way to list events for a source.** The only per-source attribute on events is `source_app`; `source_id` is stored internally and deliberately not part of the event contract. Source health comes from `SourceOut` (`last_seen_at`, `last_error`, `stats`). | Link from a source to Events filtered by its `allowed_apps` entries; do not expose `source_id`. |
| 12 | B | **Audit has no read API**, `AuditAction` has no `audit.read`, and `audit_logs` has no `(ts, _id)` index for keyset pagination (existing: `ts`, `actor_ts`, `action_ts`). | ADR-0016 §1 to 3; Stage 1. |
| 13 | N | `sanitize_details` drops any detail key containing `key`, `token`, `secret`, `password`, `hash` or `authorization`. That protects secrets but also drops harmless names such as `key_name`; audit-read output must stay consistent with it. | Re-apply `sanitize_details` on read; do not weaken it. |
| 14 | S | **Confirmed pre-existing inconsistency.** Source `allowed_apps` entries accept upper case (`^[A-Za-z0-9._-]+$`) and are stored as typed, while `EventIn.source_app` is lower-cased and lower-case only. Ingestion compares exactly (`event.source_app not in allowed`, `ingestion/service.py:69`), so a source created with `allowed_apps: ["Nginx"]` rejects every event it receives. Not caused by Day 13; not fixed in Stage 0. | Stage 1 (separate small commit): normalise `allowed_apps` to the event pattern on create/update, with a test. The Sources form must constrain input to that pattern regardless. |
| 15 | N | `frontend/src/api/schemas/common.ts` still says the backend "does not implement alerts, incidents or dashboard endpoints yet" and calls the contracts provisional. They have been live since Days 7 and 8. | Correct the comment when the new schemas are added. |
| 16 | N | `routes.ts` copy is stale: Events "planned for Day 14" is right, but Rules says "arrive with the detection engine (Days 15 to 18)" and Dashboard "Days 23 to 24". | Fix with the pages. |

No finding requires changing any existing field, route or status code.

### Status after Stage 1

| # | Status |
|---|---|
| 1 | Open (Stage 2): the schemas are written with the pages. Stage 1 added the guard: `backend/tests/contract_shapes/operator_pages.json` holds the real field names and JSON types of 14 responses, checked against the live API and the OpenAPI document |
| 2 | Open (Stage 2): the contract snapshot shows `info` is a plain string on events; the Events schema must accept five severities |
| 3, 4, 5, 6, 8, 9, 10, 11 | Open or informational for the frontend stages; no backend change was needed |
| 7 | **Resolved**: `RuleOut.params_schema` (additive) is generated from each rule's model; tests prove the published limits are the limits `PATCH` enforces |
| 12 | **Resolved**: `GET /audit` (admin only), `audit.read`, keyset indexes |
| 13 | Kept: `sanitize_details` is unchanged and the read path applies the same rules at every depth |
| 14 | **Resolved**: `allowed_apps` is normalised, de-duplicated and pattern-checked, ingestion compares case-insensitively, regression tests added |
| 15, 16 | Open (frontend copy) |

## Index and query-cost analysis

### What exists (`backend/app/db/indexes.py`)

Events: `ts_id (timestamp, _id)`, `sev_ts`, `cat_ts`, `srcip_ts`, `app_ts`, `ingested`, the partial unique
`dedupe`, and the TTL on `ingested_at`. Audit: `ts`, `actor_ts`, `action_ts`.

### Cost of today's queries

| Query | Plan | Verdict |
|---|---|---|
| time range, newest first | `ts_id` | good |
| `source_ip` / `source_app` / `category` + range | `srcip_ts` / `app_ts` / `cat_ts` | good, but the sort is `(timestamp, _id)` and those indexes end at `timestamp`, so ties on `timestamp` are sorted in memory; correct, cheap when the match set is small |
| `severity`, `min_severity` | `sev_ts` | good |
| keyset page (`$or` of two timestamp/_id clauses) | works with `ts_id`; planner choice with a second filter has not been measured | measure |

### New filters and their cost

`method`, `status_code`, `status_class`, `path`, `path_prefix`, `host` and `username` live under
`metadata.*`, for which **no index exists**. Without one, the planner uses `cat_ts` or `ts_id` for the time
range and examines every event in the range, filtering after the fetch. So:

| Risk | Why | Control (ADR-0016 §4) |
|---|---|---|
| Unbounded scan | `metadata.*` filter with no time bound reads the whole 30-day retention window | `from` required, window at most 7 days |
| Scan width in a busy window | a 7-day web window is everything nginx emitted; under `emit=errors` it is mostly 4xx/5xx, which is a large fraction on a scanned host | measure before deciding on indexes |
| Contains / regex search | full scan plus ReDoS | not offered; `path_prefix` is an anchored range, never `$regex` |
| Ingest write amplification | events are the highest-write collection; every index is paid on every insert | few indexes, partial where possible |
| Count queries | `countDocuments` on a large range is a scan | no totals |
| `$or` keyset plans | the planner can pick a poor index for `$or` clauses | verify with `explain` per filter combination |
| Limit | page size | `limit <= 200` (unchanged) |
| Audit keyset | sort is `(ts, _id)`; existing indexes end at `ts` | add `(ts, _id)`, `(actor_id, ts, _id)`, `(action, ts, _id)` in Stage 1 |

### Decision rule

Add an index only if a filter combination examines more than about **100 documents per document returned**,
or its first page takes more than about **500 ms**. Anything else is left alone, because every index is
paid for on every insert.

## Measured results (Stage 1)

**Method.** `scripts/bench-event-queries.py`, run against a disposable MongoDB 8 container labelled
`com.soc-lite.lab=operator-day14` (bound to `127.0.0.1:27119`, 1.5 GiB memory limit, tmpfs data, WiredTiger
cache 0.4 GiB; the script refuses to run against anything else). Synthetic data, seeded and reproducible:
**300,000 events** over 30 days (75 % web with a realistic status mix and a scanner share, 17 %
authentication, 8 % other; about 52,000 web events in a 7-day window) and **200,000 audit records**. Every
query is the application's own query builder, newest first, `limit 200`, sorted by `(timestamp, _id)`.
`explain('executionStats')` gives documents examined; time is the median of five runs on a laptop-class
Docker VM. The target was 1,000,000 events; the shared Docker VM has 3.8 GiB, so the size was cut to 300,000
to avoid risking the running stack. Examined-per-returned ratios do not depend on collection size, but
elapsed times do: scale them with the number of events in the window, not the collection.

### Events (before Day 14 indexes, then with them)

| Query (7-day window unless noted) | Examined / returned before | After | Time before, after | Plan after |
|---|---|---|---|---|
| newest events (control) | 1.0 | 1.0 | 5 ms, 6 ms | `ts_id` |
| `status_code=404` | 5.5 | **1.0** | 5 ms, 5 ms | `web_status_ts_id` |
| `status_code=404`, 24 h | 5.5 | 1.0 | 5 ms, 4 ms | `web_status_ts_id` |
| `status_code=404`, page 2 (keyset) | 5.3 | 1.0 | 8 ms, 4 ms | `web_status_ts_id` |
| `status_class=4` | 4.6 | 4.9 | 4 ms, 6 ms | `ts_id` (not improved, not needed) |
| `status_class=5` (rare) | 31 | 1.0 (sorted in memory over 6,216 keys) | 12 ms, 17 ms | `web_status_ts_id` |
| `status_code=418` (no match) | **52,494** | **0** | 66 ms, 0.6 ms | `web_status_ts_id` |
| `path=/admin` (rare) | **141** | **1.0** | 37 ms, 2.6 ms | `web_path_ts_id` |
| `path_prefix=/wp-` | 34 | 35 | 15 ms, 14 ms | `ts_id` (not improved) |
| `path_prefix=/` (every web event) | 1.3 | 1.3 | 4 ms, 4 ms | `ts_id` |
| `path_prefix=/nothing` (no match) | **52,494** | **0** | 76 ms, 0.6 ms | `web_path_ts_id` |
| `method=POST` | 14 | 14 | 7 ms, 9 ms | `ts_id` (no index added) |
| `host=api.shop.test` | 4.5 | 4.4 | 5 ms, 4 ms | `ts_id` (no index added) |
| `username=alice` | **1,666** | **1.0** | 83 ms, 1 ms | `username_ts_id` |
| `status_code=404` + `path_prefix=/wp-` | 36 | 6.9 | 15 ms, 7 ms | `web_status_ts_id` |
| `status_code=404` + `source_ip` | 6.3 | 4.3 | 1 ms, 1 ms | `srcip_ts` (existing) |

Reading: common filters were already cheap on `ts_id` (at most 36 documents examined per returned, under
20 ms). The three indexes are justified by the cases that were not: a rare or absent status or path (the
whole 7-day window, 52,494 documents, is examined to return nothing) and `username` (1,666 per returned).
`status_class`, `method`, `host` and broad prefixes gain nothing and got no index. No query came close to the
500 ms bound at this size; the ratio rule is what justified the indexes, so on a busier host (more events in
the window) the unindexed forms would have crossed the time bound as well. The `username` index is partial
on the field existing, so events without a user pay nothing; the two web indexes are partial on
`category: "web"`, which the API always adds when a status or path filter is used.

### Audit (before Day 14 indexes, then with them)

| Query | Examined / returned before | After | Time before, after | Plan after |
|---|---|---|---|---|
| newest records (no filter) | **1,000** (whole collection, in-memory sort) | **1.0** | 52 ms, 2 ms | `ts_id` |
| `actor_id` | 35 | 1.0 | 9 ms, 3 ms | `actor_ts_id` |
| `action=authz.denied` | 42 | 1.0 | 11 ms, 3 ms | `action_ts_id` |
| `action` + `outcome`, 7 d | 73 | 3.4 | 22 ms, 4 ms | `action_ts_id` |
| `outcome=denied` | 1,000 | 52 | 46 ms, 12 ms | `ts_id` (no index added) |
| `target_id` (rare) | **4,255** (whole collection) | **1.0** | 48 ms, 1 ms | `target_ts_id` |
| `ip` | **1,000** (whole collection) | **1.0** | 52 ms, 2 ms | `ip_ts_id` |
| `request_id` (one record) | **200,000** (whole collection) | **0** | 53 ms, 0.8 ms | `request_id` |

Without a `(ts, _id)` index even the unfiltered newest page scanned and sorted the whole collection. The
audit log is append-only and has no retention, so the unindexed lookups grow without bound: that is why
`target_id`, `ip` and `request_id` got indexes. `outcome` was left alone (52 examined per returned, constant
as the log grows).

### Cost of the indexes

| | Before | After | Factor |
|---|---|---|---|
| Insert 60,000 events (75 % web) | 2.31 s | 3.76 s | about +63 % (1.63x), roughly +24 microseconds per event |
| Insert 30,000 audit records | 0.39 s | 2.20 s | about +470 % (5.7x), roughly +60 microseconds per record |
| Event index sizes at about 420,000 events (after the insert test) | | `web_status_ts_id` 17.7 MB, `web_path_ts_id` 22.5 MB, `username_ts_id` 4.4 MB (existing: `ts_id` 19.5 MB, `srcip_ts` 14.2 MB) | |
| Audit index sizes at about 260,000 records | | `ts_id` 13.9 MB, `actor_ts_id` 14.2 MB, `action_ts_id` 13.8 MB, `target_ts_id` 16.8 MB, `ip_ts_id` 14.1 MB, `request_id` 13.1 MB (older `ts`, `actor_ts`, `action_ts` about 5.5 MB each) | |

The audit increase is large in relative terms but the absolute cost is microseconds on a collection that
receives a few records per human action; ingestion is rate limited to 600 events per key per minute. Two
risks remain: (1) the three older audit indexes (`ts`, `actor_ts`, `action_ts`) are now redundant with the
`_id` versions, so they cost write time and disk for nothing until a later cleanup drops them; (2) the
application builds missing indexes at startup, so the first start after upgrading builds six audit and
three event indexes on whatever data exists; this is quick at the sizes measured (a few seconds) but
grows with the collection.

The first, exploratory run (candidate indexes only, no `username`) agreed with these numbers; its output is
not kept.

## Existing test infrastructure extended

- `backend/tests/integration/test_route_security.py` scans every operation in the OpenAPI document for
  anonymous access, so `GET /audit` is covered automatically (401).
- New `test_operator_rbac_matrix.py`: the minimum role of every operation behind the five pages is a table;
  a new route under those prefixes fails the test until it is added, and each role is checked below and at
  its minimum.
- New: `test_audit_api.py`, `test_events_filters.py` and `tests/unit/test_events_filters.py`,
  `test_rule_params_schema_api.py` and `tests/unit/detection/test_rule_params_schema.py`,
  `test_sources_allowed_apps_case.py`, `test_response_contracts.py`.

## Stage 2: Events page (frontend)

`/events` replaces its placeholder with a read-only explorer on `GET /events` and `GET /events/{id}`.

- **Schemas:** `api/schemas/events.ts` is written from the backend models and has its own five-value severity
  (`info` included); a contract test compares its keys with `backend/tests/contract_shapes/operator_pages.json`.
- **Filters:** range (1 h, 24 h, 7 d or custom UTC), source application, source IP, method, status code or
  class, path or path prefix, username. `sanitizeFilters` mirrors the backend patterns; precedence is status over
  class, path over prefix, preset over custom range; filters are kept in the URL (no secrets) and invalid values
  are dropped with a visible note. Metadata filters (method, status, class, path, prefix, username) need a
  `from` and at most 7 days: a missing window defaults to 24 h (shown), a longer one is not sent and an
  explanation is shown.
- **Pagination:** opaque cursor, 50 per page, previous pages kept in memory.
- **Safe rendering:** every field is a React text node; `lib/safeText.ts` marks control, bidirectional and
  invisible code points. Links are built only from validated IPs and 24-hex ids through `URLSearchParams`.
- **Links:** alert detail (source addresses, evidence events) and the alerts list source column open Events
  pre-filtered (IP, window of five minutes either side for evidence).
- **States/RBAC:** loading, empty, error with retry, 404 in the drawer ("no longer stored"); readable by every
  signed-in role, no write controls exist.
- **Fixed on the way:** the top bar showed "Sample data" on `/events`.
- **Tests:** `filters.test.ts` (45), `EventsPage.test.tsx` (34), `alertLinks.test.tsx` (5), `safeText.test.ts`,
  `events.contract.test.ts`. Full frontend run: 36 files, 543 tests passing; `tsc -b`, ESLint, Prettier and
  `npm run build` clean.
- **Not done / limits (as of the Stage 2 report; closed out below):** no real-browser check, no host filter,
  stale severity comment.

### Stage 2 closeout

- **Real Chromium smoke test** (headless Chromium via Playwright against the production build, API mocked in
  the browser so no real service or database was involved; 25 checks, three consecutive runs): filters by
  keyboard (Enter applies, selects apply at once), URL sync, Clear, cursor pagination both ways, the drawer
  opening from the keyboard and from a deep link, focus moving into the dialog, `:modal` (page behind inert),
  Escape closing and cleaning the URL, focus returning to the row that opened it, a hostile event (markup in
  description and metadata, a bidi override) executing nothing and showing `‹U+202E›`, and no horizontal
  overflow at 390 px. Tab inside a native modal dialog wraps through the browser's own chrome (the document
  `BODY`) and back; it never reaches page content behind the dialog.
- **A real bug found by it and fixed:** `PageHeader` moved focus to the page heading on *every* location
  change, so changing a filter select, applying filters, paging, or closing a drawer pulled keyboard focus to
  the `<h1>` (and the drawer's focus restore lost the race). It now moves focus only when a page mounts, that
  is, on navigation to another page. Regression test in `routes.test.tsx`.
- **Host filter** added to the Events UI (`host`, lower-cased, same pattern as the API; counts as a web filter
  so it needs a window of at most 7 days like method, status, path and username).
- **Stale comment** in `api/schemas/common.ts` corrected (the alert severity schema is unchanged and still
  four values; Events has its own five-value schema).
- The smoke script is not part of the repository (it needs a browser the CI image does not install).

## Stage 3: Rules page (frontend, plus one backend test file)

`/rules` replaces its placeholder: a table of the 13 rules (state, severity range, look-back, ATT&CK ids) and a
detail drawer (`?rule=<key>`, validated against the loaded list).

- **Forms come from `params_schema`.** `features/rules/paramSchema.ts` reads the JSON Schema the backend
  publishes per rule and produces the fields: integer and number with `minimum`/`maximum`/`exclusiveMinimum`,
  booleans, enums (through `$defs`), enum lists with `minItems`/`maxItems`, and the severity-tier list. Nothing
  about any rule is written in the frontend (a test changes a bound in the schema and the form follows).
  Only local `#/$defs/...` references are followed, with a depth limit. A shape it does not know becomes a
  read-only field showing its current value, never an edit by guesswork, and the other fields stay editable.
  All 13 real rules are fully understood (test).
- **Validation** mirrors the schema limits (whole numbers, ranges, list sizes, tier counts) and one rule the
  schema cannot express: tier counts and severities must each strictly increase (the backend's own
  `SeverityPolicy` rule). It only saves a round trip; the server's refusal is shown and nothing is claimed as
  saved.
- **What is sent:** only the parameters that differ. The API merges `params` over the stored values, so
  everything else, including a parameter this form cannot edit, is untouched. A save with no change cannot be
  clicked, and a no-op request would not be audited by the backend anyway.
- **Enable/disable** (admin): disabling asks first, enabling does not. **Restore defaults** only fills the
  form from `default_params`; nothing changes until Save. **Discard changes** returns to the saved values.
- **RBAC:** admins get the controls. Analysts and viewers get the same page read-only: parameters shown with
  their limits and defaults, no inputs or buttons (the API refuses them with 403 regardless; tested).
- **Provisional warning** on the three `web.*` rules in the table and in the drawer: defaults measured in a lab
  with synthetic traffic ([day13-nginx-lab.md](day13-nginx-lab.md)), possible false alerts from crawlers and
  broken pages, possible misses of slow or low-volume scans. Defaults and thresholds were not changed.
- **Audit:** the backend records `rule.enable`, `rule.disable` and `rule.params_update` (with the new
  params) only when something actually changed. `backend/tests/integration/test_rule_update_audit.py` pins
  that: one record per effect, none for a no-op, none for a refused change, none for analysts or viewers, and
  that `updated_at` is an offset-aware UTC timestamp (the frontend parser rejects a naive one). The page tells
  the admin "Recorded in the audit log" only after the server accepted the change.
- **Contract:** `rules.contract.test.ts` compares the Zod schema with the backend's recorded field names;
  `src/test/ruleFixtures.json` is the real `GET /rules` response with nothing changed, used by the tests.
  Regenerate it from `backend/` when the rules change (the tests then show what moved):

  ```sh
  .venv/bin/python - <<'EOF'
  import json
  from app.modules.detection.rules import ALL_RULES
  from app.modules.detection.service import RulesService
  items = [RulesService.to_out(RulesService._effective(r, None)).model_dump(mode="json") for r in ALL_RULES]
  json.dump({"items": items}, open("../frontend/src/test/ruleFixtures.json", "w"), indent=1, sort_keys=True)
  EOF
  npx prettier --write src/test/ruleFixtures.json   # from frontend/
  ```
- **Tests:** `paramSchema.test.ts`, `paramForm.test.ts`, `RulesPage.test.tsx` (list, provisional marks,
  read-only roles, generated form, validation, failed and successful saves, enable/disable, drawer and URL,
  text-only rendering), `rules.contract.test.ts`; Chromium smoke (24 checks) as for Events.
- **Known limitations:** no optimistic-concurrency check (the API has no `If-Match`/version): two admins
  editing the same rule is last write wins, and the form shows the server's answer after a save.
  `updated_by` is a user id, not a name, so the drawer shows only when the rule last changed; who changed it
  is in the audit log (Stage 5 page). Alerts raised earlier keep the settings they fired under. The tier rule
  (strictly increasing) is the one validation not derived from the schema. Parameters of a shape the form does
  not know are read-only until the interpreter learns the shape.

## Stage 4: Sources and Administration pages (frontend, plus one backend test file)

Both pages use the existing APIs; no backend behaviour changed.

**Routing.** A new `/sources` route (analysts and admins; a viewer gets an access-denied page and no navigation
entry, matching the API's 403) behind a new `RequireAnalyst` guard. `/admin` stays behind `RequireAdmin`. The
API still authorises every call; the guards are convenience.

**Sources** (`features/sources/`)
- Table: name and type, status, allowed applications (or "Any application"), last seen, accepted, rejected,
  failed, active keys, last error code. Drawer (`?source=<id>`, id validated): health detail, allowed
  applications, keys.
- nginx: a standing note on the page, a per-source sentence (allowed / not allowed / any), `nginx` highlighted
  in the list, and an **Add nginx** button, because a source with an allow-list lacking `nginx` makes the
  server reject nginx events and the collector halts (Day 13).
- Admin actions: create (name pattern, type, description, allowed applications normalised like the API: lower
  case, unique, at most 50), edit (only changed fields are sent), enable/disable (disabling confirms), issue a
  key, rotate (grace 0 to 168 hours), revoke (confirms). Failed saves show the server's reason and keep the
  edit.
- Revocation uses `DELETE /api-keys/{id}` (there is no source-scoped revoke endpoint).

**The one-time key.** The value is requested with a plain function, not a React Query mutation (a mutation
keeps its response and variables in the mutation cache), handed to the page's `useIssuedKey` state and shown in
a modal `<dialog>`. It is cleared on: the dialog closing, any navigation (including Back), sign-out (or a
different user), unmount, and 2 minutes without pointer or key activity (a notice then says so). Closing
(button, backdrop, Escape) when the key was neither copied nor confirmed stored asks first. Focus returns to
the key-name field (the issuing button is disabled while it works, so the "previous focus" would be lost; a
real-browser run found this). Not done and not possible from a page: clearing the clipboard after a copy.

**Administration** (`features/admin/`)
- Users table (role, state, last sign-in, created). Create user (username, email, initial password, role);
  change role; deactivate/reactivate, each through a confirmation that states the consequence (sessions end).
  Email and password editing are deliberately not offered.
- **Last-admin protection**, in two layers: the interface locks your own row and the only active
  administrator, with the reason; and the server's 409 ("At least one active administrator must remain") is
  shown if the interface's picture was stale or two administrators raced. The backend's own protection and its
  concurrency tests are unchanged.
- **API keys:** the Sources page covers keys that belong to a source (create, rotate, revoke). The Administration
  page adds only a list of keys attached to **no** source (older keys), with revoke, so they stay visible and
  revocable. It cannot create keys.
- The initial password is typed into form state, sent through a plain request (so no mutation cache keeps it),
  masked, and never shown; the server's password-policy message is displayed as is.

**Tests.** `SourcesPage.test.tsx` (29: roles, list, nginx visibility, create/edit/disable, key issue, one-time
display, clearing on close, idle, sign-out and navigation, confirm-before-close, rotate, revoke, failures),
`AdminPage.test.tsx` (23: roles, users, role change, activation, last-admin, server errors, create user and
password secrecy, unattached keys), `sources.contract.test.ts`. The secrecy tests search the URL, local and
session storage, the query cache, the mutation cache, the title, every attribute and the console for the key
and the password. Backend: `test_admin_pages_contract.py` (key list distinguishes attached and unattached keys;
no listing ever carries a key value, hash or password; user and key lists are admin-only); existing sources,
auth-flow (last admin), API-key and RBAC suites re-run. Chromium smoke (34 checks, run twice): key dialog
stacking over the drawer, Tab containment, Escape asks, clipboard, close, idle (virtual clock), Back, revoke,
sign-out, role denial for viewer and analyst, mobile overflow.

**Known limitations.** The key and password can be read by anything running in the page or by an extension
with page access while shown (the 2-minute and close rules bound the window, they do not remove it). A copied
key stays on the clipboard. No optimistic-concurrency check on sources or users (last write wins). Source
`last_error` is the server's short code, shown as text. Password reset and email change for a user remain
available only through the API and CLI. Source kind and name cannot be edited (the API does not allow it).

## Stage 5: Audit page (frontend only)

Uses `GET /audit` from Stage 1. No backend behaviour, authorization, retention or collector change.

**Access.** `/audit` sits behind `RequireAdmin` (viewers and analysts see "Administrators only", no navigation
entry, and the page makes no API call). The API still returns 403 to them (`test_audit_api.py`,
`test_operator_rbac_matrix.py`, re-run).

**Page** (`features/audit/`). Table (time UTC, actor, action, outcome as text and badge, target, request ID).
Filters: actor, action (suggestions from known actions), outcome, target type, target ID, IP, request ID and a
time range (1 h, 24 h, 7 d, 30 d, or custom UTC). Values are validated with the backend's patterns, written to
the URL (never cursors) and invalid ones are dropped with a visible notice. Text fields apply with Search/Enter,
the outcome and range selects apply at once. Actors show the username when the users list is available,
otherwise the id. Loading, empty, filtered-empty and error states (with "Try again") reuse the shared
`ListState`.

**Drawer** (selection kept in memory, not in the URL; native modal `<dialog>`). All fields plus the details as pretty JSON
text. Details are already redacted by the server; the browser masks again (keys that look like
password/secret/token/key/hash/authorization/cookie, and any `soc_*_...` key-shaped string) before the text is
built, and control and direction characters are made visible. An `audit.read` record gets an explanation.

**Deep links.** User and API-key targets and actors open `/admin?user=` / `/admin?key=` (the Administration page
now highlights that row, or says it is not in the list; keys attached to a source are managed on Sources);
rules `/rules?rule=`, sources `/sources?source=`, alerts and incidents their pages. Request, IP, actor, action
and target also link to a filtered Audit view. Ids are shape-checked before they enter a path.

**`audit.read` without recursion.** The backend records one `audit.read` per search started without a cursor,
after the read. The page therefore must not search on its own: `staleTime: Infinity`, no refetch on focus,
reconnect or mount, no polling. Paging uses cursors (not recorded); Previous reuses the cached page. "Search
again" and applying filters are the only things that create a new search, and the page says so. Seeing
`audit.read` rows in the list is expected: it is the previous search (not this one, which is written after the
response). A fix found during testing: "Search again" with unchanged filters initially re-used the same query
key and sent nothing; every deliberate search now has its own key.

**Tests.** `AuditPage.test.tsx` (24: roles, no request for non-admins, read-only, defaults, states and retry,
filters to API parameters and URL, ranges, invalid input, clear, cursor paging and Previous without a request,
no refetch on focus/visibility/online, drawer secrecy and inert hostile text, `audit.read` note, deep links and
malformed ids), `audit.unit.test.ts`, `audit.contract.test.ts` (schema fields equal the backend's recorded
shape), three Administration highlight tests, `AppShell.test.tsx` adjusted (Audit no longer a placeholder).
Frontend suite 727 passed; TypeScript, ESLint, Prettier and build clean. Backend (disposable MongoDB, then
removed): `test_audit_api.py`, `test_operator_rbac_matrix.py`, `test_route_security.py`,
`test_admin_pages_contract.py`, `test_response_contracts.py`: 48 passed. Chromium smoke (24 checks): rows,
notice, pagination and cursor not in URL, Previous and window focus make no request, filter in URL and restored
on reload, drawer focus and Escape, deep link, secrets absent from the DOM, nothing in storage, no writes, no
console errors, viewer and analyst denied with no API call, mobile overflow.

**Known limitations.** Every search an admin makes adds an `audit.read` row (by design), so heavy use grows the
log, which has no retention. Filters are exact matches (no free-text search or partial match). Actor names
come from the users list and show as ids if that request fails. API-key targets that belong to a source cannot
be opened from Administration (only unattached keys are listed there). No export. A viewer's attempt to open
the page is not itself audited (route guard only). Smoke tests mock the API; the real API is covered by the
backend suites.

## Stage 6: Final integration and security review

Scope: review and verification of the five pages and the backend they use. Only genuine defects were fixed; no
detection threshold, collector behaviour or unrelated feature changed.

**1. Cross-page consistency.** A Chromium run over all five pages at 1280 and 390 px checked: heading, current
navigation item marked, the "Live data" footer, no horizontal page overflow, the skip link as first Tab stop,
drawer focus inside the dialog, Escape closing it and focus returning to a control, error state with "Try
again" (every page), empty state (Events, Sources, Audit), no page or console errors, and an automated axe
scan (WCAG 2 A/AA) of each page and each drawer. The pages share `PageHeader`, `Card`, `ListState`, `Pager`,
`useModalDialog` and the same tokens; no redesign was needed.

**Defects found and fixed.** (a) The Administration page's "API keys not attached to a source" table did not
scroll and overflowed a 390 px screen (`scrollable={false}` removed). (b) Audit actor links were set apart from
the adjacent role text by colour alone (axe `link-in-text-block`); they are now underlined.

**2. Zod against the backend.** `test_response_contracts.py` records the real response shapes (fields and types,
no values) into `backend/tests/contract_shapes/operator_pages.json`; the Events, Rules, Sources/keys/users and
Audit schemas each have a contract test that reads that file and fails on added, removed or retyped fields.
The write responses without a snapshot (`PATCH /rules/{key}`, `PATCH /users/{id}`, `POST /users`,
`PATCH /sources/{id}`) were checked against the OpenAPI document: they use the same response models as the
corresponding reads (`RuleOut`, `UserPublic`, `SourceOut`).

**3. Role review.** New `test_full_rbac_inventory.py` pins the minimum role of 54 operations: the
whole OpenAPI document, not only the operator pages, except eight (listed below), and checks each role below the minimum gets 403 and each
role at or above it is not refused; a new route fails the test until a role is declared. With the existing
matrix for the operator pages and the anonymous scan (`test_route_security.py`), and the frontend guards
(`RequireAuth`, `RequireAnalyst`, `RequireAdmin`; viewer and analyst get no API call and no navigation entry
for admin pages), the result is: viewer reads Events, Rules, Alerts, Incidents, Dashboard, ML status; analyst
adds Sources (read), assignable users and workflow writes; admin adds Rules writes, Sources writes, users,
API keys, Audit, detection and ML runs. Excluded from the inventory because they are not bearer-role routes:
login, refresh, logout, health, readiness, the live stream, and API-key ingestion (each has its own tests).

**4. Sensitive data.** No finding. Source scan of `frontend/src`: no `dangerouslySetInnerHTML`, `innerHTML`,
`eval`/`new Function`, `localStorage`/`sessionStorage` (the only mention is a comment), `console.log`, or
`href` built from data in a way that skips validation (links come from validated ids). One-time key and
initial password: tests search URL, both storages, query and mutation caches, title, attributes and console
(Stage 4); audit details: server redaction on read plus a second mask in the browser (Stage 5);
attacker-controlled event text and raw lines: rendered as text, with control and direction characters made
visible; the Chromium run planted `<img onerror>` in an event description and no script ran.
`test_admin_audit_trail.py` additionally checks that none of the two passwords or the three key values (issued, rotated, unattached) it
creates appears in anything `GET /audit` returns or in the stored audit documents. `npm audit
--omit=dev`: 0 vulnerabilities.

**5. Audit entries.** `test_admin_audit_trail.py` performs each administrative action the pages offer (create
user, change role, deactivate, reactivate, create source, edit source, issue key, rotate key, create and
revoke an unattached key, disable a rule) and asserts one successful record with the right actor, target and a
request ID; refused attempts by viewers and analysts create no change records. Reading: 130 records, three
pages, exactly one `audit.read`; paging, refused reads and the verification reads of the test itself add none;
a new search adds one.

**6. Regression review.** Full backend and frontend suites (below) cover event filters and cursor pagination
(`test_events_filters.py`, `EventsPage.test.tsx`), rule updates (`test_rule_update_audit.py`,
`RulesPage.test.tsx`) and source management (`test_sources*.py`, `SourcesPage.test.tsx`); no regression found.

**7. Accessibility and layout.** Covered by the axe scan and keyboard checks above, at desktop and 390 px, in
list and drawer states. Not covered: screen-reader testing by a person, forced-colours mode, zoom above 200 %.

**Known limitations (all stages, retained).** See Stages 3 to 5. In addition: the smoke tests mock the API
(real behaviour is covered by the backend suites, and no browser-to-real-backend end-to-end test exists yet);
axe finds only part of the possible accessibility problems; the audit log has no retention and every search adds
a record; the route inventory excludes the live stream and ingestion; a new key or password is readable by
anything running inside the page while shown.
