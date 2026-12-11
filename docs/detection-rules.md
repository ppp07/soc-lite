# Detection engine and rule reference

Status: verified against the source on branch `docs/day-28-technical-documentation`
(`backend/app/modules/detection/**`, `backend/app/core/config.py`, `collector/src/soc_collector/*mapping.py`).
Every default below was read from the rule classes; the registry was also imported and dumped
(`ALL_RULES`: 22 rules). Related documents: [ADR-0009](adr/0009-day6-detection-engine.md) (engine),
[ADR-0013](adr/0013-long-horizon-authentication-rules.md) (long-horizon rules),
[ADR-0017](adr/0017-geoip-and-suspicious-login.md) (geo rules), [day11-reliability.md](day11-reliability.md)
(merge reliability), [ecommerce-detection-coverage.md](ecommerce-detection-coverage.md),
[mitre-attack.md](mitre-attack.md), [ml-anomaly-detection.md](ml-anomaly-detection.md),
[alerts-and-incidents.md](alerts-and-incidents.md) (alert lifecycle and incidents),
[configuration.md](configuration.md) (all settings), [api-reference.md](api-reference.md).

The engine only records alerts. It blocks nothing, changes no account and makes no outbound call
(ADR-0003; the package is covered by the static no-process/no-network test).

## 1. Summary of registered rules

22 rules are registered (`app.modules.detection.rules.ALL_RULES`). Thresholds are "at least N matching
events/entities" (the count a tier is keyed on is stated per rule in section 5). "Window" is the rule's
own detection window; the scan additionally reads `SOC_DETECTION_LOOKBACK_SLACK_SECONDS` (default 900 s) more history.

| Rule id | On by default | Window | Tiers (count -> severity) | Group key |
|---|---|---|---|---|
| `auth.repeated_failed_login` | yes | 300 s | 5 low, 10 medium | source IP |
| `auth.brute_force` | yes | 300 s | 20 high, 100 critical | source IP |
| `auth.success_after_failures` | yes | 600 s | 10 high, 30 critical (failures before the success) | source IP |
| `auth.multiple_source_ips` | yes | 3600 s | 3 medium, 6 high (distinct IPs) | account (`metadata.username`) |
| `auth.unusual_source_ip` | yes | 3600 s (+7 d baseline) | fixed `low` | account + IP |
| `events.high_volume` | yes | 60 s | 300 info, 1000 low, 5000 medium | source IP |
| `access.repeated_denied` | yes | 300 s | 10 low, 30 medium, 100 high | source IP |
| `auth.slow_brute_force` | **no** | horizon 86400 s | 30 medium, 100 high | source IP |
| `auth.password_spray` | **no** | horizon 86400 s | 10 medium, 25 high, 60 critical (distinct accounts) | source IP |
| `auth.distributed_brute_force` | **no** | horizon 86400 s | 8 medium, 20 high, 50 critical (distinct IPs) | account |
| `web.suspicious_requests` | yes | 300 s | 3 low, 10 medium, 50 high | source IP |
| `web.not_found_scan` | yes | 300 s | 15 low, 60 medium, 300 high (and >= 10 distinct paths) | source IP |
| `web.server_errors` | **no** | 300 s | 20 low, 100 medium, 500 high | source IP |
| `auth.new_country_login` | **no** (needs GeoIP) | 3600 s (+30 d baseline) | `low`, `high` if >= 5 prior failures | account + country |
| `auth.impossible_travel` | **no** (needs GeoIP) | 43200 s | `medium`, `high` if >= 5 prior failures | account + IP pair |
| `ecommerce.checkout_failure_burst` | yes | 600 s | 3 low, 6 medium, 12 high | account handle, else IP |
| `ecommerce.checkout_flagged` | yes | 1800 s | 1 medium, 3 high | account handle, else IP |
| `ecommerce.inventory_manipulation` | yes | 600 s | 2 low, 5 medium, 15 high | account handle, else IP |
| `ecommerce.order_transition_abuse` | yes | 600 s | 3 low, 6 medium, 15 high | account handle, else IP |
| `ecommerce.admin_access_abuse` | yes | 600 s | 3 medium, 10 high | account handle, else IP |
| `ecommerce.resource_access_probing` | yes | 600 s | 3 medium, 10 high | account handle, else IP |
| `ecommerce.auth_rate_limit_abuse` | yes | 600 s | 3 low, 10 medium, 30 high | account handle, else IP |

**16 rules are enabled by default and 6 ship disabled** (`auth.slow_brute_force`, `auth.password_spray`,
`auth.distributed_brute_force`, `web.server_errors`, `auth.new_country_login`, `auth.impossible_travel`).
`ml.anomaly` alerts come from the ML scorer, not from this registry (section 9).

There are **no Linux-specific (sshd/sudo/PAM) or Nginx-specific rules by name**: Linux and Nginx events are
detected through the generic `auth.*` rules (sshd, remote PAM failures, nginx login-path failures) and the
`web.*` rules (nginx access-log requests). See section 6 for exactly which collector events reach which rule.

## 2. Rule architecture

All code is in `backend/app/modules/detection/`.

- **Base classes** (`rules/base.py`). `Rule[P]` is an abstract generic over a params model `P`. A rule declares
  class attributes `key`, `name`, `description`, `params_model`, and optionally `categories`
  (event categories fetched; `None` = all), `requires_complete_history`, `enabled_by_default` (default `True`),
  `scan_profile` (`STANDARD` or `AUTH_HORIZON`) and `uses_geo`. It implements `default_params()`,
  `lookback(params)` and `evaluate(events, params, now) -> list[Detection]`.
- **Purity.** `evaluate` receives normalized events sorted by `(timestamp, id)` and validated params, and returns
  `Detection` objects. Rules do no I/O and never read the clock (`now` is passed in). Shared helpers in
  `rules/volume.py` (`_PerIpBurst`), `rules/auth_failures.py` (`_FailedAuthByIp`) and `rules/ecommerce.py`
  (`_PerSubjectBurst`) implement the burst-per-entity pattern; web, slow and geo rules have their own logic.
- **Params schema.** `RuleParams` is a pydantic model with `extra="forbid"` and `frozen=True`. Windows use
  `WindowSeconds` (10 to 86 400 s); long-horizon rules use `HorizonSeconds` (3 600 to 604 800 s). Severity ladders
  are `SeverityPolicy` (1 to 6 tiers; `min_count` 1 to 1 000 000; tiers must strictly increase in both count and
  severity). Per-rule extra bounds are visible through `params_schema` (JSON Schema) in `GET /rules`.
- **Registry.** `rules/__init__.py` holds `ALL_RULES` (an ordered tuple of rule instances) and
  `RULES_BY_KEY`. Adding a rule means writing the class, adding it to `ALL_RULES`, and either mapping it in
  `mitre.py` or giving a reason in `UNMAPPED` (a unit test enforces this for every registered rule).
- **Enabling and disabling.** Defaults live in code. The `detection_rules` collection stores only overrides
  (`enabled`, `params`, `updated_by`, `updated_at`). No stored document means `enabled_by_default` and default
  params; an invalid stored `params` document falls back to defaults and logs `detection.rule_params_invalid`.
- **Editing through the API** (base path `/api/v1`):
  `GET /rules` and `GET /rules/{key}` (viewer or above) return `enabled`, `params`, `default_params`,
  `params_schema`, `lookback_seconds`, `mitre`, `mitre_unmapped_reason`, `attack_version`.
  `PATCH /rules/{key}` (admin only) accepts `{"enabled": bool, "params": {...}}` (at least one; unknown keys are a 422).
  `params` is merged **shallowly** onto the current params and the result re-validated, so sending `severity`
  replaces the whole ladder, while omitted top-level keys keep their value. Validation errors report field
  locations and messages but never echo submitted values. Enable/disable and parameter changes are audited
  (`RULE_ENABLE`, `RULE_DISABLE`, `RULE_PARAMS_UPDATE`). Two admins editing at once: last write wins.
  A changed parameter takes effect on the next run; existing alerts keep the `rule_params` snapshot taken when
  they were created.

## 3. Event normalization

`normalization.normalize_event` turns a stored event document into an immutable `NormalizedEvent`; it returns
`None` (never raises) for a malformed document, and such events are counted in `events_skipped_malformed`.
Stored events are never modified. Fields used:

| Field | Source and handling |
|---|---|
| `timestamp` | event time, converted to timezone-aware UTC. All windows use event time. |
| `category` | one of `authentication`, `network`, `web`, `process`, `file`, `system`, `other` |
| `action` | lower-cased; **free-form**, so rules key on category/outcome except where noted (web and e-commerce rules match exact action names) |
| `outcome` | `success`, `failure`, `unknown` (default `unknown` when absent) |
| `severity` | `info`..`critical` (used by `min_event_severity` filters) |
| `source_ip` | validated, canonicalized; its scope (loopback, private, link_local, multicast, global, other) is derived; an invalid address makes the event malformed |
| `source_app` | required; listed in volume/e-commerce alert details |
| `metadata.username` | optional account name: control characters stripped, lower-cased, cut to 64 chars. **The only account handle rules see.** |
| `metadata.status_code` | integer 100 to 599 (booleans and others ignored) |
| `metadata.method`, `.path`, `.user_agent` | web rules only; bounded (16 / 512 / 256 chars), control characters stripped; path never decoded at this stage |
| `metadata.reason` | short code `[a-z0-9_]`, at most 40 chars, otherwise dropped (used by `ecommerce.checkout_flagged`) |

Derived flags:

- `is_failed_auth` = category `authentication` and outcome `failure`.
- `is_successful_auth` = category `authentication`, outcome `success`, and the action contains no logout marker
  (`logout`, `logoff`, `signout`, `sign-out`, `log-out`).
- `is_denied` = category is not `authentication`, outcome is not `success`, and either `status_code` is 401 or 403,
  or the action contains `denied`, `deny`, `forbidden`, `unauthorized` or `unauthorised`.

Only a fixed projection of each event is loaded for detection (`timestamp`, `category`, `action`, `outcome`,
`severity`, `source_ip`, `destination_ip`, `source_app`, and `metadata.username/status_code/method/path/user_agent/reason`);
the `raw` field and the rest of `metadata` are never read. No reputation data is used. GeoIP enrichment is a
separate optional step, applied only to public IPs and only for rules with `uses_geo`.

## 4. Engine semantics

### 4.1 Matching, thresholds and windows

Most rules use `windows.find_bursts(times, window, threshold)` over one entity's matching events sorted by time:

- A burst starts at the earliest event whose following `threshold - 1` events all fall within `window` of it
  (inclusive: exactly `window` apart still counts). The first tier's `min_count` is the burst threshold.
- The burst then **absorbs every further event that arrives within `window` of the previous one**, so a continuing
  attack is one detection with one growing count, not many. Events separated by more than `window` of silence start
  a new burst.
- The window is therefore a **sliding** window anchored on event time, not a fixed bucket. The severity is the highest
  tier whose `min_count` is at most the burst's total count (`SeverityPolicy.classify`).
- Exceptions to the plain burst: `auth.success_after_failures`, `auth.multiple_source_ips`, `auth.unusual_source_ip`,
  `web.not_found_scan` and the geo and long-horizon rules, each described in section 5.
- Fixed buckets exist in exactly two places: the alert fingerprint (section 4.4) and the 5-minute counters inside the
  long-horizon burst guard (an acknowledged approximation, section 5.3).

### 4.2 Scan range, slack and the late-arrival path

For each enabled rule, the service scans `now - (lookback + slack)` to `now`, where
`lookback = rule.lookback(params)` and `slack = SOC_DETECTION_LOOKBACK_SLACK_SECONDS` (default 900, max 86 400). Re-reading
old events is harmless because alerts deduplicate. Scans are shared between rules with the same
`(categories, span, scan_profile)`. Events are loaded newest first; the cap is `SOC_DETECTION_MAX_EVENTS_PER_SCAN`
(default 100 000).

**Late arrivals** (standard-profile rules only). Windows still use event time, but events that were *stored*
within the last `SOC_DETECTION_LATE_INGEST_WINDOW_SECONDS` (default 3 600) and whose event time is older than the
scan span (but newer than `SOC_DETECTION_LATE_MAX_AGE_SECONDS`, default 86 400) are also loaded, together with the
other events from the same source IPs and accounts around them (so the rest of a delayed burst is evaluated).
Bounds: a separate per-scan event cap, and at most 500 distinct IPs/accounts followed up (exceeding it marks the
scan truncated). `SOC_DETECTION_LATE_MAX_AGE_SECONDS=0` disables the path; it is also skipped for a rule whose span is
already at least the max age. `RunSummary.late_events_evaluated` counts distinct late events.
The ingest window must be at least the run interval plus slack, or a late batch can fall between runs (config comment).
Rules with a very long lookback (`auth.unusual_source_ip`: 7 d + 1 h, `auth.new_country_login`: 30 d + 1 h) are
beyond the 24 h default max age, so for them the path adds nothing.

### 4.3 Truncation, skipped rules and baselines

- A truncated standard scan is logged (`detection.scan_truncated`) and counted in `scans_truncated`; the newest
  events win, so a flood larger than the cap can hide older activity inside the lookback.
- A rule with `requires_complete_history` (`auth.unusual_source_ip`, `auth.new_country_login`) is **skipped** when
  its scan was truncated, because a truncated baseline would flag known values as new; counted in
  `rules_skipped_incomplete_history`.
- Long-horizon rules use a dedicated authentication-only streamed scan capped by `SOC_DETECTION_SLOW_MAX_EVENTS`
  (default 200 000, max 500 000). If the cap is hit the rule is **not evaluated** and appears in `rules_skipped`
  with reason `scan_truncated`. A rule raising `RuleSkipped("entity_cap_exceeded")` (more than 50 000 distinct IPs or
  accounts) is also listed there. Rules that need GeoIP are listed with reason `geoip_unavailable` when no GeoIP
  database is configured (`SOC_GEOIP_DB_PATH`); events with no location are never treated as suspicious.
  (The `SkippedRule.reason` comment in `schemas.py` lists only two reasons; the code emits `geoip_unavailable` as well.)
- One rule raising an exception does not stop the others: it is logged and counted in `rule_errors`.
  A failure persisting one detection is counted in `detection_errors`.

### 4.4 Alert creation, deduplication and merging

Each `Detection` becomes an alert document (`new_alert_document`): rule key/name, title, description, severity and
`severity_reason`, status `new`, `entity_key`, `entities {ips, users}`, `first_seen`, `last_seen`, `count`,
`window_seconds`, `mitre` (copied at creation), `evidence_event_ids`, a `rule_params` snapshot, `details`.

1. **Fingerprint.** `sha256(rule_key | entity_key | epoch-aligned bucket of first_seen, size = window)` with a unique
   index. Two runs that see the same burst produce the same fingerprint.
2. **Merge target.** Before inserting, `find_merge_target` looks for an alert with the same rule and entity whose
   `[first_seen, last_seen]` overlaps or abuts the detection's range extended by one window each side. An **open**
   alert is preferred; only if none exists is a closed one returned.
3. **Closed alerts are not re-raised.** If the match is `resolved` or `false_positive` (or has an unknown status) the
   result is `suppressed` and nothing is written. Reopening an alert makes it mergeable again.
4. **Lost race.** If the insert hits the unique fingerprint, the engine falls back to merging into that alert.
5. **Merge rules** (`merge_changes`): `count` is the maximum seen (never summed, so repeated runs do not inflate it);
   `title`, `description` and `details` are refreshed only when the count grows; evidence ids are unioned and capped
   at 100; `entities` are unioned (at most 20 each); the time range only widens; severity only escalates (and the
   `severity_reason` follows). A merge with no change returns `unchanged`.
6. **Version-based compare-and-set (Day 11).** `alerts.version` (missing = 0) is incremented by every write. A merge
   is applied only if the alert is still open and still at the version the changes were computed from; otherwise it is
   re-read and recomputed, at most 3 attempts (`MAX_MERGE_ATTEMPTS`). Exhausting them raises `AlertMergeConflict`, is
   counted in `detection_errors`, writes nothing, and converges on the next run. If the alert closed meanwhile the
   result is `suppressed`. Status changes and assignment also bump the version.
7. **Result per detection:** `created`, `updated`, `unchanged` or `suppressed`, summed into the run summary.

The merged `count` is approximate for very long attacks (maximum of per-run counts).

### 4.5 Severity assignment and `severity_reason`

Severity is data, not code: an ordered ladder of tiers "at least `min_count` -> severity". The highest tier reached
applies. The explanation stored on the alert is
`"<count> <noun> met the <severity> tier (>= <min_count>)"`. Rules with a single configured severity
(`auth.unusual_source_ip`, geo rules) store a reason naming it. The geo rules escalate based on independent context
(failed logins from the same IP shortly before the login), described in section 5.4. Severity never decreases on merge.

### 4.6 Evidence and entities

- `evidence_event_ids`: the matching events of the detection, at most 100 (`MAX_EVIDENCE`), in time order. Some rules
  put different events first (see per rule). The alert detail endpoint (`GET /alerts/{id}`) resolves them to the
  stored events that still exist (retention can expire some).
- `entities.ips` / `entities.users`: distinct source IPs and account names, at most 20 each. Titles and descriptions
  are fixed templates filled with counts, entity and ISO timestamps; no event free text is interpolated except the
  account name or IP.
- `details`: rule-specific scalars (e.g. `distinct_usernames`, `source_apps`, `families`, `distinct_paths`).

### 4.7 Execution: on demand versus scheduled

| Trigger | How | Notes |
|---|---|---|
| On demand (API) | `POST /api/v1/detection/run` (admin) | audited as `detection.run` (`FAILURE` when any rule or detection error occurred); returns the run summary |
| On demand (CLI) | `python -m app.cli detect` | prints the summary JSON; exit 1 if `rule_errors + detection_errors > 0` |
| Scheduled | in-process loop when `SOC_DETECTION_INTERVAL_SECONDS` > 0 | **default `0` (off) in code**; `docker-compose.yml` defaults it to 60 and `.env.example` sets 60; scheduled runs are not written to the audit log |

- **Overlap.** One run at a time per process through an `asyncio.Lock`: a `POST /detection/run` while a run is in
  flight returns **409 Conflict** ("A detection run is already in progress."), is neither audited nor announced; the loop
  skips a tick while a manual run holds the lock. The lock is process-local, not distributed: several workers or the CLI
  beside the API can scan concurrently, and alert correctness then rests on the unique fingerprint and the version
  compare-and-set (day11-reliability.md).
- **Failures.** A loop iteration that raises is logged (`detection.periodic_run_failed`) and the loop continues.
- After a scheduled run the loop can fire the incident auto-grouping hook; this only happens when
  `SOC_INCIDENT_CORRELATION_ENABLED` is true (default false in code).
- Detection is therefore **on demand by default**; automatic execution is operator-controlled by the interval setting.
  Alerts appear only after the next run. Ingestion never evaluates rules.

### 4.8 Relation to incident correlation

Detection produces alerts; incidents are a separate, later step ([alerts-and-incidents.md](alerts-and-incidents.md),
ADR-0018). `incidents/correlation.py` relates two alerts only if they share an entity (a usable source IP, or an
account name that is not generic such as `root`, `admin`, `test`) **and** their time ranges are at most
`SOC_INCIDENT_CORRELATION_WINDOW_SECONDS` apart (default 3 600). Core alerts (severity at least
`SOC_INCIDENT_MIN_SEVERITY`, default `medium`, and not from a weak rule: `events.high_volume`, `ml.anomaly`,
`auth.repeated_failed_login`) start incidents; a single alert at or above `SOC_INCIDENT_SOLO_MIN_SEVERITY` (default
`high`) starts one alone, otherwise `SOC_INCIDENT_MIN_ALERTS` (default 2) related core alerts are needed. Loopback,
unspecified and multicast addresses are never a shared signal. Grouping is off unless enabled; it runs after scheduled
detection, via `POST /incidents/correlate`, or `python -m app.cli correlate`.

## 5. Rule reference

Common to all rules: alerts start in status `new`; evidence is capped at 100 events; `rule_params` on the alert records
the thresholds in force. Synthetic sketches use documentation addresses (203.0.113.0/24, 198.51.100.0/24) and a
placeholder handle; event fields not shown are irrelevant. `t` is seconds from the first event.
The sketches for the 20 non-geo rules were executed against the real rule classes with default params during this
documentation pass; the two geo rules need a GeoIP database and are described from code.

### 5.1 Authentication rules (standard profile)

Authentication-category events only (`categories = {authentication}`). These apply to any collector: SSH logins and
remote PAM failures from the Linux collector, `web_login` failures from the Nginx collector, and APORIA `login` events.

#### `auth.repeated_failed_login` (Repeated failed logins)

- Description: several failed authentications from one source IP in a short window; a low-volume signal that escalates to `auth.brute_force`.
- Matches: `category=authentication`, `outcome=failure` (any action).
- Group key: source IP (`ip:<addr>`); usernames are listed but not part of the key.
- Params/defaults: `window_seconds=300`; tiers 5 low, 10 medium. Lookback 300 s.
- Count keyed on: failed events in the burst.
- Evidence: the failed events (up to 100); entities: the IP and up to 20 distinct usernames; `details.distinct_usernames`.
- Title: `"<n> failed authentications from <ip>"`.
- MITRE: none (unmapped, a few failures are usually a typo). Incident correlation treats it as a weak rule.
- Triggering: 5 events `{category: authentication, action: login, outcome: failure, source_ip: 203.0.113.9}` at t = 0, 30, 60, 90, 120 -> one `low` alert, count 5. Ten in the window -> `medium`.
- Not triggering: 4 failures; or 5 failures spaced 100 s apart (the 5th is 400 s after the first, beyond 300 s); or 5 events with `outcome=success`.
- Limitations: **per source IP**, so failures spread across many IPs never reach the threshold (see section 7).

#### `auth.brute_force` (Potential brute-force attack)

- Description: high-volume failed authentications from one IP, consistent with automated guessing.
- Matches and grouping: as `auth.repeated_failed_login` (`ip:<addr>`).
- Defaults: `window_seconds=300`; tiers 20 high, 100 critical. Lookback 300 s. Title: `"<n> failed authentications (potential brute force) from <ip>"`.
- Evidence: failed events (up to 100) and entities as above.
- MITRE: Credential Access TA0006 / T1110 Brute Force (parent technique; sub-technique not evidenced).
- Triggering: 20 failures from 203.0.113.9 every 10 s -> `high`, count 20 (100+ -> `critical`).
- Not triggering: 19 failures in the window; 20 failures from 20 different IPs.
- Limitations: per-IP; also fires alongside `auth.repeated_failed_login` for the same IP (two alerts, different rules).

#### `auth.success_after_failures` (Successful login after repeated failures)

- Description: a success from an IP shortly after a failure burst from the same IP.
- Matches: failed auth events form bursts (threshold = first tier, 10 failures within the window); a successful auth event (`outcome=success`, not a logout action) from the same IP counts if it occurs from the threshold-th failure up to one window after the burst's end (a success in the middle of the burst counts).
- Group key: source IP (`ip:<addr>`).
- Defaults: `window_seconds=600`; tiers keyed on failures before the success: 10 high, 30 critical; `require_same_username=false` (when true, the success must carry a `metadata.username` that also failed). Lookback 1 200 s (2 x window).
- Evidence: the failures up to the success, then the success (the success is always the last id; `details.success_event_id`, `details.failures`, `details.same_username`). Count is failures + 1.
- Title: `"Successful login from <ip> after <n> failures"`.
- MITRE: T1110 Brute Force (TA0006) and T1078 Valid Accounts (TA0001).
- Triggering: 10 failures from 203.0.113.9 at t = 0..180 (step 20), then a success from the same IP at t = 400 -> `high`, count 11.
- Not triggering: 9 failures then a success; a success more than one window after the last failure (e.g. failures ending t = 180, success at t = 900 with window 600); a success from a different IP.
- Limitations: success before the threshold-th failure is not counted; per IP only, so spraying a success from another address is not linked; with `require_same_username` events without a username never match.

#### `auth.multiple_source_ips` (Logins from multiple source IPs)

- Description: one account logged in successfully from several distinct IPs within a window. Can be benign (VPN, mobile, NAT).
- Matches: successful auth events **with** `metadata.username`; others are ignored.
- Group key: account (`user:<name>`). Sliding window over the account's logins; an episode lasts while the window holds at least the threshold of distinct IPs.
- Defaults: `window_seconds=3600`; tiers keyed on distinct IPs: 3 medium, 6 high. Lookback 3 600 s. Title: `"<user> logged in from <n> source IPs"`.
- Evidence: the logins of the episode (up to 100); `details.distinct_source_ips`; `count` is the number of login events.
- MITRE: T1078 Valid Accounts (TA0001).
- Triggering: successful logins for `alice` from 198.51.100.1, .2, .3 within 3 minutes -> `medium`.
- Not triggering: the same three logins without `metadata.username`; two IPs only; three IPs spread over more than an hour.
- Limitations: requires the account handle; NAT/VPN/mobile users trigger it; a shared account name merges unrelated people.

#### `auth.unusual_source_ip` (Login from a new source IP)

- Description: a successful login for an established account from an IP never seen for it in the baseline.
- Matches: successful auth events with `metadata.username`. Baseline = the account's earlier logins in the last `baseline_days` (plus the window); the account is established with at least `min_baseline_logins` earlier logins; the new IP must first appear within the last `window_seconds`.
- Group key: `user:<name>|ip:<addr>` (one alert per new account-IP pair).
- Defaults: `window_seconds=3600`, `baseline_days=7` (1 to 90), `min_baseline_logins=5`, `severity=low` (a single configured severity, not a ladder). Lookback 7 d + 1 h. `requires_complete_history=true`.
- Evidence: the single login event; `details.prior_logins`, `details.known_source_ips`; `count=1`. Title: `"<user> logged in from new source IP <ip>"`.
- MITRE: T1078 (TA0001). No GeoIP or reputation data.
- Triggering: `alice` with 5 successful logins from 198.51.100.1 over the previous 3 days, then a successful login from 198.51.100.77 a minute ago -> `low` alert.
- Not triggering: only 4 earlier logins; or the IP was already used in the baseline; or no username.
- Limitations: baseline is bounded by event retention (`SOC_EVENT_RETENTION_DAYS`, default 30); skipped when the scan is truncated; needs `metadata.username`.

### 5.2 Volume and denial rules

Grouped per source IP. Share params: `window_seconds`, a severity ladder, and `min_event_severity` (events below it are not counted, default `info` = all).

#### `events.high_volume` (High-volume security events)

- Matches: **all categories**, all outcomes, events at or above `min_event_severity`.
- Group key: source IP. Defaults: `window_seconds=60`; tiers 300 info, 1000 low, 5000 medium; `min_event_severity=info`. Lookback 60 s.
- Evidence: the events (up to 100); `details.source_apps`; description mentions the number of source apps. Title `"<n> events from <ip>"`.
- MITRE: none (volume alone is not adversary behaviour). Weak rule for incident correlation.
- Triggering: 300 events of any kind from 203.0.113.9 within 60 s (e.g. 10 per second for 30 s) -> `info` alert.
- Not triggering: 299 events; 400 events from 400 different IPs.
- Limitations: noisy collectors and NAT gateways trigger it; raise `min_event_severity` or the tiers.

#### `access.repeated_denied` (Repeated denied or unauthorized access)

- Matches: `is_denied` events: not authentication, outcome not success, and `status_code` 401/403 or an action containing `denied`/`deny`/`forbidden`/`unauthorized`/`unauthorised`; at or above `min_event_severity`. Failed logins are excluded (covered by `auth.*`).
- Group key: source IP. Defaults: `window_seconds=300`; tiers 10 low, 30 medium, 100 high; `min_event_severity=info`. Lookback 300 s.
- Evidence and fields as `events.high_volume`. Title `"<n> denied or unauthorized access events from <ip>"`.
- MITRE: none (unmapped, mapping would be guesswork).
- Triggering: 10 events `{category: web, action: http_request, outcome: failure, metadata: {status_code: 403}}` from 203.0.113.9 within 5 minutes -> `low`. The APORIA actions `admin_access_denied`, `admin_action_denied` and `customer_resource_access_denied` also match (their names contain `denied`).
- Not triggering: 10 failed `login` events with status 403 (authentication category is excluded); 9 events; `auth_rate_limited` (HTTP 429, no denial marker).
- Limitations: per IP; anonymous requests refused by an upstream proxy never reach SOC-Lite.

### 5.3 Long-horizon authentication rules (all disabled by default; experimental)

ADR-0013. Authentication-only streamed scan (successes and failures), horizon 86 400 s by default (`horizon_seconds`
3 600 to 604 800), own cap `SOC_DETECTION_SLOW_MAX_EVENTS`; evaluated in a worker thread; no late-arrival recovery. Every
rule needs the entity's failures to be at least `min_failure_share` (default 0.2) of its authentications, so busy
gateways and shared service accounts are skipped (trade-off: an attacker behind a busy shared IP or account is missed).
A success from the same sources is context in the text and `details`, never a severity input. Burst guards use fixed
5-minute buckets, so a burst straddling a bucket boundary can be split (consequence: a slow-rule alert alongside the
burst-rule alert, not a missed detection). Per-IP account sets and per-account IP sets are capped at 1 000 (flagged
`accounts_capped`/`ips_capped`, text "at least N"). Window recorded on the alert = the horizon.
Evidence: failures first (up to 95), then up to 5 supporting successes.

#### `auth.slow_brute_force` (Low-and-slow brute force)

- Matches: failed auth from one IP, at least `severity.tiers[0].min_count` (30) failures, failures in at least `min_active_hours` (6) distinct hours of the horizon, the busiest 5-minute bucket holding at most `max_burst_share` (0.5) of the failures, failure share >= 0.2.
- Group key: `ip:<addr>`. Defaults: tiers 30 medium, 100 high (keyed on failures). Lookback 86 400 s.
- MITRE: T1110 (TA0006).
- Triggering: 40 failures from 203.0.113.9 spaced 30 minutes apart over 20 hours, plus a few successes -> `medium`, count 40 (executed).
- Not triggering: 40 failures within 10 minutes (a burst, left to the burst rules); failures under 20% of the IP's authentications.
- Limitations: experimental thresholds; no username needed.

#### `auth.password_spray` (Password spraying)

- Matches: failed auth from one IP with `metadata.username`; at least 10 distinct accounts (first tier), at least `min_failures` (15) named failures, average failures per account at most `max_avg_failures_per_account` (3.0; not applied when the account set overflowed), failure share >= 0.2.
- Group key: `ip:<addr>`. Defaults: tiers keyed on distinct accounts: 10 medium, 25 high, 60 critical. Users listed up to 20.
- MITRE: T1110.003 Password Spraying (TA0006).
- Triggering: 20 failures from 203.0.113.9 against 20 different usernames, 10 minutes apart -> `medium`, count 20 (executed).
- Not triggering: the same failures without `metadata.username`; 20 failures against 3 accounts (average above 3).
- Limitations: needs the account handle; ignores events without it.

#### `auth.distributed_brute_force` (Distributed brute force)

- Matches: failed auth with `metadata.username`; the account failing from at least 8 distinct IPs (first tier), at least `min_failures` (20) failures, no single IP above `max_single_ip_share` (0.25) of the failures, failure share >= 0.2.
- Group key: `user:<name>`. Defaults: tiers keyed on distinct IPs: 8 medium, 20 high, 50 critical.
- MITRE: T1110 (TA0006); T1110.004 deliberately not used (reuse of credentials cannot be shown).
- Triggering: 24 failures for `bob`, each from a different IP in 198.51.100.0/24, over a few hours -> `high`, count 24 (executed).
- Not triggering: 24 failures from only 3 IPs; failures under 20% of the account's authentications.
- Limitations: needs the account handle; a shared account name merges people.

### 5.4 Geographic authentication rules (ADR-0017; disabled; need a GeoIP database)

Both need `SOC_GEOIP_DB_PATH` pointing at a local MMDB file; without one they appear in `rules_skipped` with reason
`geoip_unavailable`. They use successful auth events with `metadata.username` and a resolved location (events with none
are ignored). The escalation block is shared: `severity` (base), `escalated_severity` (default `high`),
`failures_before_escalation=5`, `failure_window_seconds=600`; the escalated severity must not be lower than the base.
Escalation happens when at least 5 failed logins **from the login's own source IP** occurred in the 600 s before the
success (independent of geography). Location data is an estimate; VPNs, mobile networks and travel cause benign hits.
The alert details include `geoip_db_build` as evidence of data age.

#### `auth.new_country_login` (Login from a new country)

- Matches: a successful login for an account with at least `min_baseline_logins` (5) earlier *located* logins in the last `baseline_days` (30; 1 to 90), from a country code not seen in that baseline, occurring within the last `window_seconds` (3 600).
- Group key: `user:<name>|country:<CC>`. Defaults: `severity=low`, `escalated_severity=high`. Lookback 30 d + 1 h; `requires_complete_history=true`.
- Evidence: up to 20 preceding failures then the login; `details.country`, `known_countries`, `prior_located_logins`, `failures_before_success`.
- MITRE: T1078 (TA0001).
- Triggering: `alice` with 5 or more earlier logins located in one country, then a login from a different country -> `low`; with 5+ failed logins from that same IP just before -> `high`.
- Not triggering: first login from a country already in the baseline; account with too little history; unlocated IP.
- Limitations: baseline bounded by retention (30 d default equals the default baseline); private IPs have no location.

#### `auth.impossible_travel` (Impossible travel between logins)

- Matches: two consecutive successful logins of one account (with locations), from different IPs, at most `window_seconds` (43 200) apart, at least `min_distance_km` (500) apart; the distance minus each location's accuracy radius (`default_accuracy_km=100` when unknown) divided by elapsed hours (minimum 60 s) must exceed `max_speed_kmh` (900).
- Group key: `user:<name>|travel:<ip1>><ip2>`. Defaults: `severity=medium`, `escalated_severity=high`. Lookback 43 200 s.
- Evidence: first login, up to 20 preceding failures of the second IP, second login; `count=2`; details with distance, speed, elapsed minutes.
- MITRE: T1078 (TA0001).
- Triggering: `alice` logs in from an IP located about 9 000 km away 60 minutes after a login from another IP -> `medium`.
- Not triggering: same source IP both times; locations under 500 km apart; a gap that gives a plausible speed.
- Limitations: consecutive-pair only; VPN/proxy/stale records cause benign hits.

### 5.5 Web rules (Nginx access log; ADR-0015)

Only events with `category=web` and `action=http_request` (the Nginx collector's access-log events). Error-log events
(`nginx_error`) are not counted and login-path failures (`web_login`, authentication category) feed the auth rules.
The source IP is the collector's `$remote_addr`; forwarded-for headers are never read. Only path and user agent are
inspected, never the query string. With the collector's default emit policy only responses with status >= 400 (or a
malformed request) are sent, so successful probes are invisible. Thresholds are provisional.

#### `web.suspicious_requests` (Suspicious web requests)

- Matches: requests whose path (percent-decoded at most twice, lower-cased) contains a `..` segment (traversal), a sensitive segment (`.env`, `.git`, `.ssh`, `id_rsa`, `wp-config.php` ..., or prefixes `.env.` / `wp-config.`), a sensitive substring (`/etc/passwd`, `/etc/shadow`, `/proc/self/`, `/latest/meta-data`), starts with a probe prefix (`/phpmyadmin`, `/cgi-bin/`, `/actuator`, `/vendor/phpunit` ...), or whose user agent contains a scanner token (`sqlmap`, `nikto`, `nuclei`, `gobuster` ...). Generic clients (curl, python-requests) and real login pages are deliberately not listed.
- Params: `window_seconds=300`; `families` (default all four: `traversal`, `sensitive_file`, `probe_path`, `scanner_agent`; drop some to quiet noise); tiers 3 low, 10 medium, 50 high. Lookback 300 s.
- Group key: source IP. Evidence: matching requests; `details.families`. Title `"<n> suspicious web requests from <ip>"`.
- MITRE: T1190 Exploit Public-Facing Application (TA0001) and T1595.002 Vulnerability Scanning (TA0043). It shows attempts, not success.
- Triggering: 3 events `{category: web, action: http_request, outcome: failure, metadata: {status_code: 404, path: "/.env"}}` from 203.0.113.9 within 5 minutes -> `low` (executed).
- Not triggering: a traversal in the query string only (`path: "/shop"`, `query: "file=../../etc/passwd"`, executed: no alert); 2 matching requests; a renamed scanner user agent.
- Limitations: no query-string or body inspection; client-chosen user agent; default emit policy hides 200 responses.

#### `web.not_found_scan` (Repeated 404 responses across many paths)

- Matches: `http_request` events with `status_code=404` and a path. A run needs at least the first tier (15) 404s **and** at least `min_distinct_paths` (10; 2 to 10 000) distinct paths within the window (path counted without query string as stored in `metadata.path`).
- Params: `window_seconds=300`; tiers 15 low, 60 medium, 300 high (on 404 count). Group key: source IP. Lookback 300 s. Once met, the run absorbs further events within one window of the previous one.
- Evidence: the 404 events; `details.distinct_paths`. Title `"<n> not-found responses across <k> paths for <ip>"`.
- MITRE: T1595.003 Wordlist Scanning (TA0043).
- Triggering: 15 requests to `/p0`..`/p14`, each answered 404, 5 s apart from 203.0.113.9 -> `low` (executed).
- Not triggering: 15 404s for the same path (a broken asset in a loop); 404s on 9 distinct paths.
- Limitations: broken crawlers can trigger it.

#### `web.server_errors` (Burst of web server errors) - disabled by default

- Matches: `http_request` events with `status_code` 500 to 599 and severity at or above `min_event_severity` (default `info`).
- Params: `window_seconds=300`; tiers 20 low, 100 medium, 500 high. Group key: source IP. Lookback 300 s. Title `"<n> server error responses from <ip>"`.
- MITRE: none (an outage looks the same). Disabled because it is as often a fault as an attack.
- Triggering (after enabling): 20 events with `status_code: 502` to one client IP in 5 minutes -> `low` (executed with default params).
- Not triggering: 19 events; 4xx responses.
- Limitations: outages and deployments trigger it.

### 5.6 E-commerce rules (APORIA; Day 24)

Detailed rationale and the full event matrix: [ecommerce-detection-coverage.md](ecommerce-detection-coverage.md).
These seven rules share one implementation (`_PerSubjectBurst`) and one params model: `window_seconds` (default 600)
and a severity ladder.

- **Matching:** exact lower-cased `action` equality with the rule's action name(s). The `category` shown below is
  used **only to choose which events are loaded**; an event with a different category than listed is never fetched,
  so the sender must use the listed category. Outcome is not checked.
- **Group key:** the account handle in `metadata.username` (`acct:<handle>`, a pseudonymous `acct-<16 hex>` keyed hash,
  never an email), else the source IP (`ip:<addr>`) for events with no handle. Different accounts never merge, even from
  one IP; one account across many IPs is one subject.
- **Evidence/entities:** matching events (up to 100), distinct IPs, accounts and source apps; `details.subject`
  (`acct` or `ip`), `details.distinct_ips`, `details.source_apps`. Title `"<n> <summary> for account <handle>"` or
  `"... for address <ip>"`; the description ends with an advisory next step ("Nothing is blocked automatically").
- **MITRE:** none for any of the seven (reasons recorded in `UNMAPPED`).
- **Enabled by default:** yes, all seven.

| Rule | Action(s) matched | Category loaded | Window | Tiers |
|---|---|---|---|---|
| `ecommerce.checkout_failure_burst` | `checkout_failed` | other | 600 s | 3 low, 6 medium, 12 high |
| `ecommerce.checkout_flagged` | `checkout_flagged`, except events whose `metadata.reason` is `repeated_failures` | other | 1800 s | 1 medium, 3 high |
| `ecommerce.inventory_manipulation` | `inventory_manipulation_attempt` | other | 600 s | 2 low, 5 medium, 15 high |
| `ecommerce.order_transition_abuse` | `order_transition_rejected` | other | 600 s | 3 low, 6 medium, 15 high |
| `ecommerce.admin_access_abuse` | `admin_access_denied`, `admin_action_denied` | web | 600 s | 3 medium, 10 high |
| `ecommerce.resource_access_probing` | `customer_resource_access_denied` | web | 600 s | 3 medium, 10 high |
| `ecommerce.auth_rate_limit_abuse` | `auth_rate_limited` | web | 600 s | 3 low, 10 medium, 30 high |

Each rule's lookback equals its window (600 s, or 1 800 s for `checkout_flagged`).

Per-rule notes:

- **`ecommerce.checkout_failure_burst`** - One account failing to place an order repeatedly (card or price probing, a scripted client). Reason codes in `metadata.reason` are not used by the rule.
  Triggering: 3 events `{category: other, action: checkout_failed, outcome: failure, source_ip: 203.0.113.9, metadata: {username: "acct-0123456789abcdef"}}` within 10 minutes -> `low` (executed).
  Not triggering: 2 failures; 3 failures spread over 3 different accounts (executed: no alert).
- **`ecommerce.checkout_flagged`** - The storefront's own verdict (for example a large first order from a new account). A threshold of 1 is deliberate. Flags with reason `repeated_failures` are excluded so one episode is not reported twice (it is the failure burst's job).
  Triggering: one `checkout_flagged` event (`outcome: unknown`) with a handle -> `medium`; three in 30 minutes -> `high`.
  Not triggering: the same event with `metadata.reason: "repeated_failures"` (executed: no alert).
- **`ecommerce.inventory_manipulation`** - Cart quantities the storefront UI cannot produce (fractions, negatives, above the line limit); refused by APORIA. Triggering: 2 `inventory_manipulation_attempt` events within 10 minutes -> `low`. Not triggering: one event.
- **`ecommerce.order_transition_abuse`** - Order status changes refused (illegal transitions, staff-only changes attempted). Triggering: 3 `order_transition_rejected` in 10 minutes -> `low`. Not triggering: 2 events (a stale page or double click).
- **`ecommerce.admin_access_abuse`** - Refusals on admin pages or actions. Triggering: 3 `admin_access_denied` (category `web`, outcome `failure`) with the same handle in 10 minutes -> `medium`; 10 -> `high`. Not triggering: 2 events. These events also match `access.repeated_denied` (per IP, 10 or more), so one episode can produce both alerts.
- **`ecommerce.resource_access_probing`** - An account requesting orders/addresses that belong to someone else (identifier enumeration); APORIA reports only ids that exist under another account. Triggering: 3 `customer_resource_access_denied` in 10 minutes -> `medium`. Not triggering: 2 events.
- **`ecommerce.auth_rate_limit_abuse`** - A source repeatedly hitting APORIA's authentication rate limiter (HTTP 429), covering endpoints with no failed-login signal (registration, reset). Triggering: 3 `auth_rate_limited` events (no handle) from 203.0.113.9 in 10 minutes -> `low`, grouped by IP (executed). Not triggering: 2 events. It does **not** match `access.repeated_denied` (429 and no denial marker).

Known limitations (e-commerce): only `username`, `status_code`, `method`, `path`, `user_agent` and `reason` reach the
rules (no order value, `audit_action` or signals), so staff-side abuse via `admin_action` is not detected; handles are
keyed hashes SOC-Lite cannot reverse; the rules trust the sender's action names; events with no handle (e.g.
`auth_rate_limited`) are grouped by IP only, so an attacker rotating accounts from one address is seen by these rules
only for such events.

## 6. Which collector events reach which rules

| Source event (collector) | Stored as | Reaches |
|---|---|---|
| sshd accepted login (remote IP) | `authentication` / `ssh_login` / `success` (severity `medium` for root) | `auth.success_after_failures`, `auth.multiple_source_ips`, `auth.unusual_source_ip`, geo rules, `events.high_volume` |
| sshd failed password (remote IP) | `authentication` / `ssh_login` / `failure` | `auth.repeated_failed_login`, `auth.brute_force`, `auth.success_after_failures`, long-horizon rules |
| sshd invalid user, max auth attempts, pre-auth close | `authentication` / outcome `unknown` | not counted as failures (avoids doubling); `events.high_volume` only |
| PAM auth failure with remote IP | `authentication` / `pam_auth_failure` / `failure` | counted as a failed authentication by the `auth.*` rules |
| sudo, su, local PAM failure (no remote IP) | `process`, `source_ip` = the configured `host_ip` (dropped if none) | **no dedicated rule**; only `events.high_volume` (all categories) can see them, and `access.repeated_denied` only if an action name has a denial marker or status is 401/403 (none of the collector's action names do) |
| nginx login-path failure | `authentication` / `web_login` / `failure` | `auth.*` failed-login rules (per source IP) |
| nginx access log request | `web` / `http_request` | `web.*` rules; status 401/403 also `access.repeated_denied`; `events.high_volume` |
| nginx error log | `web` or `system` / `nginx_error` / `unknown` | `events.high_volume` only |

(Collector mapping: `collector/src/soc_collector/mapping.py` and `web_mapping.py`; see [collectors.md](collectors.md).)
Linux events carry `metadata.username` when the log line has one, so account-based rules work for them; whether it is
present depends on the log line.

## 7. Known limitations (read these)

1. **Per-IP failed-login thresholds.** `auth.repeated_failed_login`, `auth.brute_force` and `auth.success_after_failures`
   count failures per source IP. Failures spread across many IPs (a botnet, rotating proxies) stay below every
   threshold. The only account-level mitigation is `auth.distributed_brute_force`, which ships **disabled**, needs
   `metadata.username`, a failure share of at least 20% and at least 8 IPs / 20 failures.
2. **Shared-IP effects.** Everything keyed on an IP aggregates everyone behind it (NAT, office, VPN, proxy,
   CDN-less hosting): the alert's `entities.users` lists every account that failed from that address, and the
   count mixes their failures. Nothing attributes the activity to one person. Incident correlation treats a shared
   source IP as a signal (loopback/unspecified/multicast excluded), so unrelated alerts from one shared address can be
   grouped into one incident, and generic account names (`root`, `admin`, `test`, ...) are deliberately not used.
3. **Account-level correlation needs an account handle.** `auth.multiple_source_ips`, `auth.unusual_source_ip`,
   `auth.password_spray`, `auth.distributed_brute_force`, both geo rules and `auth.success_after_failures` with
   `require_same_username` only work for events carrying `metadata.username`; events without it are silently
   ignored by those rules. The e-commerce rules fall back to the source IP when the handle is absent.
4. **Anonymous requests blocked at the proxy never reach SOC-Lite.** SOC-Lite only sees what a collector or
   an application sends (for APORIA: events the storefront chooses to report; anonymous visitors gated by its proxy
   are not sent). Nginx requests that succeed are invisible unless the collector emits `all`.
5. **No cross-account distributed correlation.** There is no rule that links failures across both many accounts and
   many IPs at once; `auth.password_spray` is per IP and `auth.distributed_brute_force` is per account. Incident
   grouping links alerts only through a shared IP or non-generic account name.
6. **Detection is on demand by default.** `SOC_DETECTION_INTERVAL_SECONDS` defaults to `0` in code (the Compose file
   and `.env.example` use 60). With `0`, alerts appear only after `POST /detection/run` or `python -m app.cli detect`.
   Automatic execution is an operator decision; ingestion never triggers rules.
7. **Event-time windows and bounded scans.** Events delayed beyond the late-arrival bounds are not detected; scans are
   capped and a flood can hide older activity; truncated scans skip baseline and long-horizon rules (reported in the
   run summary).
8. **Process-local run lock** (no distributed lock); correctness across workers relies on the unique fingerprint and
   alert versioning.
9. **Disabled rules produce nothing** until an admin enables them: the three long-horizon rules, both geo rules
   (which also need a GeoIP database) and `web.server_errors`.
10. **Provisional thresholds.** Web, long-horizon and e-commerce thresholds come from reasoning and synthetic data, not
    production traffic. The merged alert `count` is approximate for very long attacks.
11. **Rules are advisory.** Nothing is blocked, locked or changed; a match is not proof of compromise.

## 8. Tests that evidence this behaviour

`backend/tests/unit/detection/` (`test_rules.py`, `test_slow_rules.py`, `test_web_rules.py`, `test_geo_rules.py`,
`test_ecommerce_rules.py` (74 cases), `test_normalization.py`, `test_windows_severity_mitre.py`, `test_rule_params_schema.py`)
and `backend/tests/integration/` (`test_detection_api.py`, `test_detection_persistence.py`, `test_detection_scenarios.py`,
`test_detection_overlap.py`, `test_detection_failure_recovery.py`, `test_alert_merge_race.py`, `test_geo_detection.py`,
`test_ecommerce_detection.py` (23 cases), `test_rule_update_audit.py`, `test_rule_params_schema_api.py`).

## 9. Not in the registry: `ml.anomaly`

ML anomaly alerts (rule key `ml.anomaly`, "ML anomaly (Isolation Forest)") are produced by the ML scoring service
(`app/modules/ml/`), not by `ALL_RULES`, and are off unless `SOC_ML_ENABLED` is set. They share `persist_detection`
with the rule engine, so they deduplicate, merge and respect closed alerts identically, but they are advisory,
unmapped to MITRE and treated as a weak rule by incident correlation. See [ml-anomaly-detection.md](ml-anomaly-detection.md).

## 10. Reproducing the rule list

From `backend/`, with placeholder environment values and no database:

```
SOC_ENVIRONMENT=development .venv/bin/python -c "from app.modules.detection.rules import ALL_RULES; \
print(len(ALL_RULES)); [print(r.key, r.enabled_by_default, r.default_params().model_dump(mode='json')) for r in ALL_RULES]"
```
