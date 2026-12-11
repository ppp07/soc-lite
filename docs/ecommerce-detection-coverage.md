# E-commerce detection coverage (Day 24)

What SOC-Lite does with each event the APORIA storefront sends, which detections were added, and what was
verified. Companion to the [integration contract](ecommerce-integration-contract.md) (the wire format, unchanged
and still compatible with Day 23) and APORIA's `docs/SOC-LITE-INTEGRATION.md` (how events are produced).

## 1. Principles

- **Detect patterns, not single events.** One failed payment, one refused request or one typo is normal.
  Every new rule needs a count within a window; the only threshold of 1 is `ecommerce.checkout_flagged`, because
  the event *is* the storefront's own verdict.
- **Group by pseudonymous account.** APORIA sends `metadata.username = acct-<16 hex>`, a keyed hash of the login
  email (never an email). Rules group by it, so accounts never merge, and fall back to `source_ip` for events with no
  account. Nothing else from `metadata` is trusted except the bounded `reason` code.
- **Additive.** Seven new rules, one new optional normalized field (`reason`). No existing rule, threshold or default
  changed (guarded by tests). The 15 original rules keep their keys, defaults and enablement.
- **Advisory only.** Alerts describe and suggest what to review. Nothing is locked, blocked or changed anywhere.
- **No rule just for coverage.** Events that are not suspicious on their own, or whose abuse is already caught
  elsewhere, are stored and searchable only (section 3).

## 2. New rules

All are enabled by default, evaluate per account (or address), use the standard scan (no GeoIP, no long horizon),
and are tuned from the Rules page like the others. Thresholds are *matching events within the window*.

| Rule | APORIA action(s) | Window | Severity ladder | Why this threshold |
|---|---|---|---|---|
| `ecommerce.checkout_failure_burst` | `checkout_failed` | 10 min | 3 low, 6 medium, 12 high | 1 to 2 failures are ordinary (price moved, sold out); 3 matches APORIA's own local flag threshold. |
| `ecommerce.checkout_flagged` | `checkout_flagged` except `reason = repeated_failures` | 30 min | 1 medium, 3 high | The event is APORIA's verdict (large first order from a new account). Failure-based flags are excluded because `checkout_failure_burst` already reports that behaviour from the underlying failures: one episode, one alert. |
| `ecommerce.inventory_manipulation` | `inventory_manipulation_attempt` | 10 min | 2 low, 5 medium, 15 high | The storefront UI cannot send these quantities, so even two are hand-made; a lone event could be a buggy client. |
| `ecommerce.order_transition_abuse` | `order_transition_rejected` | 10 min | 3 low, 6 medium, 15 high | A single refusal is a stale page or double click. |
| `ecommerce.admin_access_abuse` | `admin_access_denied`, `admin_action_denied` | 10 min | 3 medium, 10 high | Customers have no reason to request admin pages. `access.repeated_denied` sees the same events per address at 10 or more; this one is per account and three times more sensitive. |
| `ecommerce.resource_access_probing` | `customer_resource_access_denied` | 10 min | 3 medium, 10 high | APORIA only reports ids that exist under another account, so each event is a real foreign-record request (identifier enumeration). |
| `ecommerce.auth_rate_limit_abuse` | `auth_rate_limited` | 10 min | 3 low, 10 medium, 30 high | Covers endpoints with no failed-login signal (registration, password-reset and verification spam). One refusal is a user retrying too fast. |

**Evidence.** Every alert lists the matching stored events (first 100), the account handle in *Users*, the source
addresses, the window, *why this severity* (the tier reached) and a description ending in an advisory next step.
**MITRE.** None of the seven is mapped, each with a recorded reason (refused or heuristic behaviour does not select an
ATT&CK technique); this follows the existing convention for `access.repeated_denied`.
**Duplicates.** Alerts are keyed by (rule, entity, epoch-aligned bucket of the window), and a detection whose time range overlaps or abuts an existing alert for the same rule and entity is merged into it: re-running detection, re-delivered events
(dedupe by fingerprint at ingestion) and late events merge into the same alert; the count grows instead of a second
alert appearing.
**Incidents.** Unchanged correlation (only applies when auto-grouping is enabled, `SOC_INCIDENT_CORRELATION_ENABLED`, off by default in code): alerts of medium severity or above that share an account handle or a usable address within an
hour group into an incident when at least 2 related qualifying alerts exist; a single alert of high severity or above opens one alone. Low alerts never open an incident by themselves.

## 3. Event-to-detection coverage matrix

Dispositions: **S** stored only; **D** detected when observed; **T** detected after a threshold or pattern;
**C** contributes through correlation or an existing rule; **X** deliberately not detected.
"Accepted" and "searchable" were verified for every row by `test_every_aporia_event_kind_is_accepted_and_searchable`
(ingest, then `GET /events?action=…`).

| APORIA event | `action` (category / outcome) | Disposition | Rule(s) | Severity / evidence | Incident | Notes and limits |
|---|---|---|---|---|---|---|
| `login_succeeded` | `login` (authentication / success) | S, C | existing: `auth.success_after_failures`, `auth.multiple_source_ips`, `auth.unusual_source_ip`, geo rules (opt in) | per rule | via those alerts | Same `acct-` handle as the failures, so `require_same_username` works. |
| `login_failed` | `login` (authentication / failure) | T | existing: `auth.repeated_failed_login` (5), `auth.brute_force` (20), `auth.password_spray`, `auth.distributed_brute_force`, slow variants (opt in) | per rule | via brute force and similar | APORIA's own limiter allows 5 attempts a minute per address. A single failure never alerts. |
| `account_registered` | `account_registered` (other / success) | S, X | none | n/a | no | Not an authentication success, so it cannot mask or fake a login. Registration spam surfaces as `auth_rate_limited`. |
| `email_verified` | `email_verified` (other / success) | S, X | none | n/a | no | Normal lifecycle. |
| `email_verification_failed` | `email_verification_failed` (other / failure) | S, X | none | n/a | no | Tokens are 256-bit; failures are expired or reused links. No rule: guessing is infeasible, and a spike is better seen in Events. |
| `password_reset_requested` | `password_reset_requested` (authentication / unknown) | S, C | none | n/a | no | Not a failed or successful login. Abuse is throttled by APORIA and shows as `auth_rate_limited`. |
| `password_reset_completed` | (other / success) | S, X | none | n/a | no | Useful context when reading an account's timeline. |
| `password_reset_failed` | (other / failure) | S, X | none | n/a | no | Expired or invalid link. |
| `auth_rate_limited` | (web / failure) | T | `ecommerce.auth_rate_limit_abuse` | low to high by count | medium and above only | Per address (the event has no account). Does not match `access.repeated_denied` (no denial marker, status not 401/403). |
| `admin_access_denied` | (web / failure) | T, C | `ecommerce.admin_access_abuse`; also `access.repeated_denied` (10+) | medium, high at 10 | yes | Anonymous visitors are gated by APORIA's proxy and are never sent. |
| `admin_action_denied` | (web / failure) | T, C | `ecommerce.admin_access_abuse`; also `access.repeated_denied` | medium, high at 10 | yes | Customer or forged session calling an admin action. |
| `customer_resource_access_denied` | (web / failure) | T, C | `ecommerce.resource_access_probing`; also `access.repeated_denied` | medium, high at 10 | yes | Only for ids that exist under another account. |
| `admin_action` | (system / success) | S, X | none | info; medium for archive, cancel, stock removal | no | **Gap:** legitimate by definition, so a volume rule would mostly fire on busy staff. Detecting a compromised or abusive admin needs `metadata.audit_action` to be readable by rules (see section 7). |
| `checkout_failed` | (other / failure) | T | `ecommerce.checkout_failure_burst` | low, medium, high | medium and above | Reason codes (`price_changed`, `out_of_stock`, ...) are in the stored event, not used by the rule. |
| `checkout_flagged` | (other / unknown) | D | `ecommerce.checkout_flagged` (not for `repeated_failures`) | medium, high at 3 | yes | APORIA's own heuristics: large first order from a brand-new account. Order value and account age are in the event metadata. |
| `inventory_manipulation_attempt` | (other / failure) | T | `ecommerce.inventory_manipulation` | low, medium, high | medium and above | Quantities the UI cannot send. |
| `order_transition_rejected` | (other / failure) | T | `ecommerce.order_transition_abuse` | low, medium, high | medium and above | Races (`CONFLICT`) are not reported by APORIA. |
| `integration_check` | (system / success) | S, X | none | n/a | no | Connectivity probe; must never alert. |

Candidate scenarios from the Day 24 brief:

| Candidate | Outcome |
|---|---|
| A. Suspicious checkout behaviour | Implemented: `checkout_failure_burst`, `checkout_flagged`. |
| B. Inventory manipulation | Implemented for refused quantities: `inventory_manipulation`. **Not implemented:** *suspicious inventory changes by staff* (needs the audit action, section 7). |
| C. Order state manipulation | Implemented: `order_transition_abuse`. |
| D. Administrative abuse | Implemented: `admin_access_abuse`, plus `resource_access_probing` for customer-to-customer access. |
| E. Suspicious account behaviour | **Existing rules already cover it**, once handles correlate: failures then success is `auth.success_after_failures` (10 failures per address; tune `require_same_username`), many addresses per account is `auth.distributed_brute_force`, many accounts per address is `auth.password_spray`. Rate limiting is the new `auth_rate_limit_abuse`. No new rule: another one would duplicate these. |

## 4. False-positive considerations

| Rule | Ordinary behaviour that can still trigger it | Mitigation |
|---|---|---|
| `checkout_failure_burst` | A shopper retrying through several price changes or stock-outs; shared household account | Low severity at 3, so no incident; raise tiers if sales are volatile. |
| `checkout_flagged` | A genuine first large purchase (a laptop) by a new customer | Medium, advisory (verify the order). Raise `HIGH_VALUE` in APORIA if it is common. |
| `inventory_manipulation` | A browser extension or a stale script sending odd quantities | Needs 2 events for low and 5 for medium. |
| `order_transition_abuse` | Staff clicking stale pages | Low at 3. |
| `admin_access_abuse` | A staff member whose role was just reduced, or a customer following a bookmarked admin link | 3 in ten minutes is unusual for a bookmark; medium, not an incident alone. |
| `resource_access_probing` | A customer opening an old order link that belongs to another logged-in family member | Needs 3. |
| `auth_rate_limit_abuse` | Many users behind one NAT hitting the limiter | Per address; low at 3. Tune per environment. |

## 5. Tests

SOC-Lite (`backend`, Mongo via an isolated throwaway container):

- `tests/unit/detection/test_ecommerce_rules.py`: 74 cases. For every rule: one below the threshold, exactly at it, every
  severity tier boundary (count and one below), account correlation, no contamination between accounts, one account across
  many addresses, fallback to the address, window edge (exactly at the window, one second beyond, two bursts), evidence is
  exactly the matching events, exact action matching, evidence cap, parameter overrides and validation; the repeated-failure
  flag not reported twice; a whole ordinary customer session raising nothing; no personal data in detections;
  `reason` normalization (strict).
- `tests/integration/test_ecommerce_detection.py`: 23 cases through the real API (source key, ingest, detection run, alerts,
  events, incidents): each suspicious pattern raises the right alert with severity, count and evidence resolving to the stored
  events; ordinary activity produces no alert at all; every APORIA event kind is accepted and searchable; threshold
  boundary then the same alert growing; accounts never contaminate each other; retried batches cannot inflate a count;
  out-of-order and late (one hour old) delivery; incident grouping by shared account; a lone low alert opens no incident;
  allow-list, invalid-event and bad-key controls still hold; the storefront's repeated-failure flag is not reported a
  second time (a regression test for the scan projection, see 6).
- Updated, not weakened: the registry-wide tests (`test_detections_are_well_formed` gained a triggering pool per new rule;
  "originals keep defaults" still asserts exactly 7 originals; MITRE completeness covers the new keys). The tests that
  hard-code how many rules run now expect 15 and 16 (the new rules are on by default), and the rule-listing test names the
  seven keys. The Day 20 contract test that said every shopping example alerts nothing now says exactly one does: the
  documented unusual-checkout example raises one medium `ecommerce.checkout_flagged` alert, nothing else from that address.
- Frontend: rule fixtures regenerated (22 rules), a pseudonym note on the alert page with two tests.

Results (SOC-Lite `main` at `a1bc885` plus this branch, Mongo in a throwaway container):

| Suite | Result |
|---|---|
| backend unit (incl. performance tests) | 1105 passed |
| backend integration | all passed (run in chunks, see `ecommerce-e2e-validation.md`, Notes) |
| frontend (vitest) | 770 passed in 50 files |
| `ruff check`, `ruff format --check`, `mypy app tests` (258 files, strict), `tsc -b`, eslint, prettier, `npm run build` | clean |

## 6. End-to-end validation

A real APORIA storefront drove a real, isolated SOC-Lite built from this branch: 10 detection scenarios and the 6
Day 23 delivery tests all passed. The run found one real defect that no in-memory test could: the scan projection
did not include `metadata.reason`, so the repeated-failure flag was alerted twice. It is fixed and covered by an
integration test. Details, evidence and reproduction steps: `docs/ecommerce-e2e-validation.md`.

## 7. Known limitations and unsupported scenarios

- `metadata` is not exposed to rules beyond `username`, `status_code`, `method`, `path`, `user_agent` and (new) `reason`.
  Rules that need `audit_action`, `entity`, order value or `signals` would require widening normalization the same
  way `reason` was added. That is why staff inventory or admin-change abuse (`admin_action`) is not detected.
- Thresholds are per rule and global, not per customer segment. Detection windows are sliding (a burst is a run of events each within the window of the previous one); only the alert deduplication fingerprint uses a fixed, epoch-aligned bucket of the window, and overlapping ranges are merged regardless of bucket. This is the same for every rule (see [detection-rules.md](detection-rules.md)).
- The rules trust the sender's `action` names and handles; a source key is bound to a source and `allowed_apps`, but a
  compromised APORIA could send false events or suppress real ones. Handles are keyed hashes: SOC-Lite cannot resolve
  them (by design); the APORIA team can.
- An account that rotates addresses is still one account; an attacker rotating *accounts* from one address is seen
  by the per-address rules only for events that carry no account (`auth_rate_limited`), and by `auth.password_spray`
  for logins.
- Detection runs on SOC-Lite's schedule or on demand: alerts appear after the next run.
