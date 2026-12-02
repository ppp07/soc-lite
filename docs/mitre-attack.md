# MITRE ATT&CK Mapping

> Status: **Partly implemented (Day 6)** in `backend/app/modules/detection/mitre.py`
> (ATT&CK Enterprise **v20.1**, IDs checked against attack.mitre.org). The rules and
> mappings in the "Implemented" table below are live; the "Planned" table is the longer-term design.

## How mapping works

- Each detection rule declares one or more ATT&CK entries:
  `{tactic_id, tactic, technique_id, technique, subtechnique_id?}`.
- Mappings are copied onto each alert at creation time, so historical alerts keep the
  mapping that was valid when they fired.
- Incidents aggregate the techniques of their alerts.
- The dashboard shows a tactic × technique heatmap, and alerts can be filtered by
  technique ID.
- A unit test validates that every rule has at least one mapping (or is explicitly
  marked `unmapped` with a reason) and that IDs match the expected format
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
| `auth.repeated_failed_login` | unmapped | n/a | A few failures are usually a typo; volume is covered by `auth.brute_force` |
| `events.high_volume` | unmapped | n/a | Volume alone is not adversary behaviour |
| `access.repeated_denied` | unmapped | n/a | Denials do not show what the actor is trying to do |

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
| `web.exploit_attempt` | requests matching common exploit patterns (path traversal, SQLi probes) | Initial Access (TA0001) | T1190 Exploit Public-Facing Application |
| `exfil.volume_spike` | outbound bytes far above an entity's baseline | Exfiltration (TA0010) | T1048 Exfiltration Over Alternative Protocol |
| `ml.anomaly` | IsolationForest anomaly score above threshold | depends on dominant features | mapped heuristically (e.g. auth-failure-driven → T1110), else `unmapped` |

Rule thresholds and mappings will be reviewed when each rule is implemented. Any change
is recorded in that rule's PR.
