# Day 19 demonstration guide: a real-system lab, end to end

This guide reproduces the Day 19 demonstration: real SSH, sudo and nginx activity on Linux containers,
shipped by the real collector to the real backend, through detection, correlation, a simulated response
playbook and the audit trail, and then shown in the real UI. What was observed in the reference run is in
[day19-demonstration-report.md](day19-demonstration-report.md).

It is a **lab**. Everything is disposable, private to one Docker network, and labelled
`com.soc-lite.lab=day19`. Nothing touches the SOC-Lite stack you may be running, and nothing here is evidence
of production readiness.

## What it builds

| Container (all `soccollab-*`) | What it is |
|---|---|
| `soccollab-mongo` | MongoDB 7 on tmpfs (data disappears with the container), no host port |
| `soccollab-backend` | the real backend image built from `./backend`, read-only filesystem |
| `soccollab-tls` | a TLS terminator with a lab CA in front of the backend (collectors use HTTPS) |
| `soccollab-ubuntu` | Ubuntu 24.04 with real `sshd`, `sudo`, PAM and `rsyslog`; runs the real collector |
| `soccollab-nginx-ubuntu` | the distribution's real nginx writing real logs; runs the real collector |
| `soccollab-client` | the benign actor (its own address) |
| `soccollab-attacker`, `soccollab-attacker2` | two hostile actors with different addresses |
| `soccollab-frontend` | the real frontend image, published on **127.0.0.1:19080 only** |

Safety properties, all enforced by the lab's guard or checked by the CLI: every resource name starts with
`soccollab-` and carries the Day 19 label; no privileged containers, no host networking, no Docker socket;
capabilities are dropped and only the minimum the lab measured is added; the only published port is the
frontend on loopback; cleanup is by label; `docker compose`, `system prune` and volume deletion of anything
unlabelled are refused. The attacks target only the lab's own containers. Nothing reaches a third party.

## Prerequisites

- Docker Desktop (or Docker Engine) with about 4 GiB of memory and 6 GiB of free disk for images.
- `uv`, `python3`, `curl`.
- `playwright-cli` (only for the browser walkthrough): `npm install -g @playwright/cli@latest`.
- Do **not** run the pytest labs (`-m lab`) while the Day 19 lab is up: they refuse to start when other
  `soccollab-*` resources exist.

## Run it

All commands run from the `collector/` directory.

```bash
cd collector
export PYTHONPATH=src
CLI="uv run --project ../backend python -m tests.lab.day19"

$CLI up        # builds images (cached after the first time), starts the lab, creates sources and keys,
               # starts both collectors, creates three UI accounts, starts the frontend. 1 to 3 minutes.
$CLI run       # scenarios A to F; prints PASS/FAIL per check; writes docs/day19-evidence/evidence.json
tests/lab/day19_ui.sh   # the browser walkthrough; writes docs/day19-evidence/screenshots/*.png
$CLI status    # what is running
$CLI verify    # proves no non-Day-19 Docker resource changed
$CLI down      # removes ONLY Day 19 resources, verifies, deletes the throwaway credentials
```

To run some scenarios only: `$CLI run --only A,B`. Scenario F needs E, and E needs B and C, run in the same
lab. The UI walkthrough needs the lab running with data from `run`. While the lab is up you can open
http://127.0.0.1:19080 and sign in as `demo-viewer`, `demo-analyst` or `demo-approver`; their random passwords
are in `collector/tests/lab/.state/day19/state.json` (mode 0600, git-ignored, deleted by `down`).

## The scenarios and what to expect

| | Scenario | Expected result |
|---|---|---|
| A | Normal activity: two SSH logins, two sudo commands, ordinary HTTP from the benign client | no alert at all; the backend holds only the error response (the collector's default policy emits status >= 400) |
| B | 24 wrong SSH passwords, then the right one, then probing of 6 non-existent accounts and bad sudo | `auth.repeated_failed_login`, `auth.brute_force`, `auth.success_after_failures`; `ssh_invalid_user` events |
| C | traversal, secret-file and probe requests; 30 distinct 404 paths; 25 gateway errors from a second attacker | `web.suspicious_requests`, `web.not_found_scan`, `web.server_errors` |
| D | GeoIP: first with no database, then with a synthetic one | both geo rules reported as `geoip_unavailable`; then `auth.impossible_travel` for the account, nothing for the control account |
| E | correlation | one automatic incident for the first attacker's five related alerts, each with a stored explanation; the two unrelated alerts stay ungrouped; a second run creates nothing |
| F | simulated playbook | viewer 403; analyst request 201 then pending; analyst approve 403; another admin approves; four-eyes refused; reject needs a note; run completes; audit records it; the target is unchanged |

The reference run: 65 checks across the six scenarios, all passing.

## Verifying by hand

```bash
# the lab's own view of what it holds (no host port needed: calls run inside the backend container)
docker ps --filter label=com.soc-lite.lab=day19 --format '{{.Names}}\t{{.Status}}\t{{.Ports}}'
docker exec soccollab-ubuntu tail -n 5 /var/log/auth.log          # the real sshd/sudo lines
docker exec soccollab-nginx-ubuntu tail -n 5 /var/log/nginx/lab-combined.log
docker exec soccollab-ubuntu passwd -S <victim account>           # status P: not locked
```

Then, in the UI: Events (the attacker's address), Rules (the two geo rules enabled), Sources (delivery counters),
Incidents and the incident page ("Why these alerts are grouped"), Response (the three runs), Audit.

## GeoIP, honestly

A private Docker network cannot produce public source addresses, so real SSH sessions cannot be geolocated.
Scenario D therefore writes four SSH log lines through the target's real syslog daemon (`logger`) and lets the
real collector ship them. The public addresses (81.2.69.10, 202.196.224.5) are only **lookup keys** into a small
synthetic database whose places are invented (the backend test fixture). The result shows the rule logic and
the enrichment path, never geographic accuracy, and no address is ever sent to a lookup service. The
`auth.new_country_login` rule needs about six days of login history and is not demonstrated here.

## Cleanup

`$CLI down` removes every container, network and volume carrying the Day 19 label, one by one, each verified as
ours, then compares the non-lab Docker resources with the snapshot taken at `up`. To remove the built images
(optional, they are shared with the other labs): `uv run --project ../backend python -m tests.lab.labctl rmi`.
Nothing else is ever deleted: not your Compose stack, not its volumes, not other images.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `refusing to start: lab resources already exist` | A previous lab is still there. Run `$CLI down`. If a Day 12 or Day 13 lab left resources, clean them with `SOC_LAB_LABEL_VALUE=<its label> python -m tests.lab.labctl down` |
| `no Day 19 lab is recorded` | `down` deleted the state, or `up` never finished. Run `up` again |
| the frontend does not answer on 19080 | the port is in use on the host; stop whatever holds it (the lab never touches other containers) |
| a scenario waits and then fails on "delivered" | the collector was slow or the lab is under load. Look at the collector's state and log inside the target (how is described in [day12-collector-lab.md](day12-collector-lab.md)) and the backend log with `docker logs soccollab-backend`, then re-run that scenario |
| scenario F says "run E first" | F needs the incident from E in the same lab |
| a 409 in the UI walkthrough | a run for that incident and playbook is already active (the duplicate guard). Use a fresh lab |
| `playwright-cli: command not found` | install it (see prerequisites); the scenarios themselves do not need it |
| first `up` takes many minutes | it builds the images; later runs reuse the layers |

## Known limitations

- Container targets on a Docker VM: real Linux services, but not bare-metal hosts, systemd journald or
  SELinux. Platform notes are in [day12-collector-lab.md](day12-collector-lab.md).
- One Ubuntu target and one nginx host (the lab also supports Rocky Linux; the Day 12 and 13 labs cover it).
- All addresses are private, so the simulated `block_ip` reports `not_blockable` (by design).
- The dashboard page still uses simulated data and says so; it is not part of this demonstration.
- Evidence comes from one run (plus the earlier runs that found and fixed script bugs, listed in the report).
