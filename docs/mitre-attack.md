# MITRE ATT&CK Mapping

> Status: **Partly implemented (Day 6; web rules added Day 13; e-commerce rules Day 24)** in
> `backend/app/modules/detection/mitre.py` (ATT&CK Enterprise **v20.1**, IDs checked against
> attack.mitre.org). The rules and mappings in the "Implemented" table below are live; the "Planned" table
> is the longer-term design. Per-rule detection logic is in [detection-rules.md](detection-rules.md).

## How mapping works

- Each detection rule declares one or more ATT&CK entries:
  `{tactic_id, tactic, technique_id, technique, explanation}` (a sub-technique is just a `technique_id` of the form `T####.###`; there is no separate field).
- Mappings are copied onto each alert at creation time, so historical alerts keep the
  mapping that was valid when they fired.
- Alerts can be filtered by technique ID (`GET /alerts?technique_id=T1110`, matched on
  `mitre.technique_id`) and the rule list (`GET /rules`) returns each rule's mapping, or
  `mitre_unmapped_reason`.
- **Not implemented (design intent only):** aggregating techniques onto incidents and a tactic x
  technique heatmap on the dashboard. No backend or frontend code does either today.
- A unit test (`test_every_rule_is_mapped_or_explicitly_unmapped`) validates that every registered rule is
  either mapped or listed in `UNMAPPED` with a reason (and `ml.anomaly`, raised by the ML scorer rather
  than an engine rule, is listed as unmapped), and the mapping model validates ID formats
  (`TA####`, `T####`, `T####.###`).

See [ADR-0007](adr/0007-mitre-attack-mapping.md).

## Implemented rule mappings (Day 6)

| Rule key | Tactic | Technique | Note |
|---|---|---|---|
| `auth.brute_force` | Credential Access (TA0006) | T1110 Brute Force | Parent technique: the events do not reveal guessing vs spraying vs stuffing |
| `auth.slow_brute_force` | Credential Access (TA0006) | T1110 Brute Force | Persistent slow failures; sub-technique not evidenced (ships disabled) |
| `auth.password_spray` | Credential Access (TA0006) | T1110.003 Password Spraying | One IP, many accounts, few attempts each (ships disabled) |
| `auth.distributed_brute_force` | Credential Access (TA0006) | T1110 Brute Force | Not T1110.004: credential reuse cannot be shown from authentication events (ships disabled) |
| `auth.success_after_failures` | Credential Access (TA0006); Initial Access (TA0001) | T1110 Brute Force; T1078 Valid Accounts | A success after a failure burst may be a guess that worked |
| `auth.multiple_source_ips` | Initial Access (TA0001) | T1078 Valid Accounts | Can be benign (VPN, NAT) |
| `auth.unusual_source_ip` | Initial Access (TA0001) | T1078 Valid Accounts | Can be benign (new device) |
| `auth.new_country_login` | Initial Access (TA0001) | T1078 Valid Accounts | Often benign (VPN, travel, mobile network); GeoIP is an estimate |
| `auth.impossible_travel` | Initial Access (TA0001) | T1078 Valid Accounts | Often benign (VPN, proxy, wrong record); a prompt to verify, not evidence |
| `auth.repeated_failed_login` | unmapped | n/a | A few failures are usually a typo; volume is covered by `auth.brute_force` |
| `events.high_volume` | unmapped | n/a | Volume alone is not adversary behaviour |
| `access.repeated_denied` | unmapped | n/a | Denials do not show what the actor is trying to do |
| `web.suspicious_requests` | Initial Access (TA0001); Reconnaissance (TA0043) | T1190 Exploit Public-Facing Application; T1595.002 Active Scanning: Vulnerability Scanning | Day 13. The log shows the attempt, not success. The scanner user agent is client-chosen |
| `web.not_found_scan` | Reconnaissance (TA0043) | T1595.003 Active Scanning: Wordlist Scanning | Day 13. Many 404s across many distinct paths; can also be a broken crawler |
| `web.server_errors` | unmapped | n/a | Day 13 (ships disabled). A 5xx burst is as often an outage as an attack |
| `ecommerce.checkout_failure_burst`, `ecommerce.checkout_flagged`, `ecommerce.inventory_manipulation`, `ecommerce.order_transition_abuse`, `ecommerce.admin_access_abuse`, `ecommerce.resource_access_probing`, `ecommerce.auth_rate_limit_abuse` | unmapped | n/a | Day 24. Each has a recorded reason in `UNMAPPED` (refused or heuristic storefront behaviour does not select an ATT&CK technique; `auth_rate_limit_abuse` defers sign-in guessing to the `auth.*` rules, T1110) |
| `ml.anomaly` (ML scorer, not an engine rule) | unmapped | n/a | A statistical outlier is not a technique |

T1078 spans four tactics (Initial Access, Persistence, Privilege Escalation, Stealth); only
Initial Access is attached because that is what the rules observe. Each mapping carries an
`explanation`; a unit test asserts every rule is either mapped or listed with a reason.

## Planned rule mappings

| Rule key | Detection | Tactic | Technique |
|---|---|---|---|
| `brute_force.classic` | ≥ N failed logins from one IP to one account in T seconds | Credential Access (TA0006) | T1110.001 Brute Force: Password Guessing |
| `brute_force.spraying` | one IP failing against many accounts | Credential Access (TA0006) | T1110.003 Brute Force: Password Spraying |
| `brute_force.distributed` | many IPs failing against one account | Credential Access (TA0006) | T1110 Brute Force |
| `login.success_after_failures` | successful login after a burst of failures | Credential Access (TA0006); Initial Access (TA0001) | T1110 Brute Force; T1078 Valid Accounts |
| `login.impossible_travel` | two logins whose distance/time implies impossible speed | Initial Access (TA0001) | T1078 Valid Accounts |
| `login.new_country` | first login from a country for this user | Initial Access (TA0001) | T1078 Valid Accounts |
| `login.off_hours` | login outside the user's baseline hours | Initial Access (TA0001) | T1078 Valid Accounts |
| `login.disabled_or_privileged` | login attempt to disabled account, or privileged account from new source | Initial Access (TA0001); Privilege Escalation (TA0004) | T1078 Valid Accounts |
| `network.port_scan` | one source touching many destination ports in a short window | Discovery (TA0007) | T1046 Network Service Discovery |
| `web.exploit_attempt` | superseded by `web.suspicious_requests` (Day 13, above); SQLi and other query-string signatures are not built (the rules do not see the query) | Initial Access (TA0001) | T1190 Exploit Public-Facing Application |
| `exfil.volume_spike` | outbound bytes far above an entity's baseline | Exfiltration (TA0010) | T1048 Exfiltration Over Alternative Protocol |
| `ml.anomaly` | IsolationForest anomaly score above threshold | n/a | **Decided: stays unmapped** (listed in `UNMAPPED`; see the Implemented table). Heuristic mapping from dominant features was considered and rejected as guesswork |

Rule thresholds and mappings will be reviewed when each rule is implemented. Any change
is recorded in that rule's PR.

## Web rules: attempts, not confirmed exploitation (Day 13)

`web.suspicious_requests` and `web.not_found_scan` describe **requests that look like** attempts
against a public-facing application. They do not show that anything was exploited:

- An alert means "a source sent requests matching these signatures". The access log records the
  request and nginx's status code; it does not record what the application did. A `404` or `403`
  suggests a probe that failed; a `200` is *not* proof of exploitation either (a catch-all page
  also answers `200`), and with the default `emit = "errors"` such requests are not even sent.
- T1190 is attached because these requests are what attempts against that technique look like,
  not because an exploit succeeded. **Confirmed exploitation** needs evidence the web logs do not
  contain (application or host telemetry, an unexpected process, data leaving the host) and is not
  something these rules claim.
- T1595.002 / T1595.003 are reconnaissance: scanning, which is by nature an attempt.
- A user agent is client-chosen, and a scan can be a benign crawler or a security test.

## Verification (Day 13)

`T1190` (Exploit Public-Facing Application, TA0001 Initial Access), `T1595.002` (Active Scanning:
Vulnerability Scanning, TA0043 Reconnaissance) and `T1595.003` (Active Scanning: Wordlist
Scanning, TA0043 Reconnaissance) were checked against attack.mitre.org on 2026-12-06.
