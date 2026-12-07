# 0017. GeoIP enrichment and suspicious-login rules

- Status: Accepted (experimental: both rules ship disabled)
- Date: 2026-12-07

## Context

Day 15 adds geographic context to authentication events and two rules that use it. Constraints
from earlier decisions: rules are pure and the detection package may not use the network or run
processes ([ADR-0003](0003-simulated-response-only.md), [ADR-0009](0009-day6-detection-engine.md));
events have no geo fields and the schema should not change ([ADR-0008](0008-day5-backend-core-decisions.md));
account names live in `metadata.username`. Source IPs are personal data: they must not be sent to
a third-party lookup service.

## Decision

### Data source: a local MMDB file that the operator supplies

| Option | Verdict |
|---|---|
| Online lookup API | **Rejected.** Sends every address to a third party; breaks ADR-0003; adds latency and an outage mode to detection |
| MaxMind GeoLite2 (City/Country) | Supported. Free, but needs an account and licence key, EULA terms and periodic updates (weekly releases) |
| DB-IP Lite (City/Country) | Supported. Same MMDB format; CC BY 4.0 (attribution required), no key, monthly releases |
| Commercial MaxMind / DB-IP | Supported (same format) |
| Bundle a database in the image | **Rejected.** Licence redistribution questions, stale the day it ships, bloats the image |

SOC-Lite reads any MaxMind-format database through the `maxminddb` library (Apache-2.0, memory-mapped,
read-only) from `SOC_GEOIP_DB_PATH`. **Nothing is bundled or downloaded**: the operator chooses the
database, accepts its licence and updates it by replacing the file (the resolver is created at
process start, so restart the backend after replacing it). Unset, missing or corrupt files degrade to
"no GeoIP" with a logged error; the application and every other rule keep working.

`app/modules/geoip/` is independent of events, rules and any application: `GeoResolver` is a
protocol (`lookup(ip) -> GeoLocation | None`, `available`, `build_date`), so another source can
replace the MMDB reader without touching rules.

### Enrichment is an in-memory view

`enrich_geo(events, resolver)` returns copies of normalized events with `geo` set. It runs in the
service only for rules that declare `uses_geo`, only for public (`IpScope.GLOBAL`) addresses, and
nothing is written back: **no location is stored on events or in `metadata`**, so there is no schema
or retention change and the stored data stays exactly what the collector sent. Private, loopback,
link-local, multicast, reserved, CGNAT, documentation, IPv4-mapped private and invalid addresses are
never looked up (`None`). Records without a valid two-letter country are `None`; invalid or
non-finite coordinates are dropped while keeping the country; `registered_country` is never used as
a fallback because it says where a block is registered, not where the user is. Names are bounded and
stripped of control characters before they can reach an alert.

### Rules

Both rules: category authentication, successful logins only, need `metadata.username`, ignore events
without a resolved location, **disabled by default** (they are only meaningful with a database and
need tuning), MITRE T1078 (Valid Accounts) with the caveat in the mapping text.

| Rule | Fires when | Default severity |
|---|---|---|
| `auth.new_country_login` | An established account (at least 5 earlier *located* logins in 30 days) logs in successfully from a country not seen for it in the baseline, within the last hour | Low |
| `auth.impossible_travel` | Two consecutive successful logins for one account, from different IPs within 12 hours, whose implied speed exceeds 900 km/h **after subtracting both locations' accuracy radii** (100 km assumed when the database gives none), and at least 500 km apart | Medium |

Escalation is the only severity change, and it is **independent of geography**: if at least 5
failed logins from the *same source IP* occurred in the 10 minutes before the successful login
(the pattern `auth.success_after_failures` also watches), severity rises to High and the reason
says so. This covers "failed logins followed by success" from an unfamiliar place without making a
single unfamiliar location look like compromise. Missing GeoIP never alerts and never escalates.
Failure counts and thresholds are parameters; all parameters are validated and shown on the Rules
page (the form is generated from `params_schema`).

Explainability: each alert has the two places, distance, accuracy allowance, elapsed time, implied
speed or known-country list, the failure count, evidence ids (both logins and up to 20 preceding
failures) and `details.geoip_db_build`, the build date of the database used, so a stale database is
visible in the alert. Descriptions state that GeoIP is an estimate and name VPNs, mobile networks
and travel as benign explanations. Coordinates are not copied into alerts.

### Run behaviour

- With a geo rule enabled and no usable database, the rule is reported in `RunSummary.rules_skipped`
  with reason `geoip_unavailable` and logged. It is **not** evaluated as if every location were unknown.
- `auth.new_country_login` sets `requires_complete_history`: a truncated scan skips it rather than
  treating known countries as new (same as `auth.unusual_source_ip`).
- Enrichment runs once per scan in a worker thread; lookups are cached per address (bounded at 100,000
  entries so attacker-chosen addresses cannot grow memory).
- Existing rules, collectors, schema and API shapes are unchanged. Two existing tests that enumerated
  rules were adjusted to the new rules.
- Nothing blocks, locks or changes any account or address (ADR-0003).

## Deliberately not built

- **Off-hours detection.** It needs each user's time zone and working pattern, which are not in the
  events; guessing would raise false alerts. Deferred until there is a profile source.
- **ASN / VPN / hosting-provider classification.** Needs a second database and a maintained list; the
  MMDB reader would support it, but its accuracy is not understood well enough to alert on.
- **A separate "failures then success" rule.** `auth.success_after_failures` already exists; geography
  only adds context to it (escalation above).
- **Storing locations on events or showing them on the Events page.** Would add stored personal
  data and a retention question; the evidence lives in the alert.
- **Automatic database download or update.** Outbound calls and licence acceptance are the operator's.

## Limitations

- GeoIP is an estimate. Accuracy varies by country and provider, city-level data is often wrong, and
  addresses can be re-assigned between database releases. Mobile carriers and corporate or satellite
  egress often geolocate to a head office or another country.
- VPNs, proxies, Tor, CGNAT and cloud-hosted clients produce benign "new country" and "impossible
  travel" results and also hide real attackers. A matching country is not evidence of safety.
- Only successful logins that the collector tags with `metadata.username` are compared.
  Retention bounds the baseline (`SOC_EVENT_RETENTION_DAYS`, default 30 days): with the default
  `baseline_days=30` an account must have been active for that long, and the baseline cannot reach
  past retention.
- Consecutive-pair comparison reports both neighbouring pairs when an attacker logs in between two
  genuine logins; they are separate alerts (one per IP pair).
- IPv6 lookups work only if the database has IPv6 data.
- The defaults are starting points chosen by reasoning, not tuned on real traffic. No accuracy,
  precision or recall figure exists for these rules, and none is claimed.
- The Rules page does not yet show that a rule needs a database: the skip is visible in the run
  summary and logs only.
- Replacing the database file requires restarting the backend.
