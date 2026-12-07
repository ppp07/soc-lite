# Simulated response playbooks: operator guide

Design and decisions: [ADR-0019](adr/0019-simulated-response-playbooks.md). API:
[api.md](api.md#response-simulated). Threat notes: [security.md](security.md).

## What this is, and is not

A playbook is an ordered list of response steps for an incident. SOC-Lite **simulates** them: each step
records, as structured data, what a real tool *would* do. It never blocks an address, disables an account,
isolates a machine, runs a command, calls another system or sends a message, and no setting turns that on.
Everything in the UI says *Simulated*, and every stored result says `simulated: true` and
`real_world_effect: "none"`.

Use it to rehearse a response, review what a containment would touch, and keep a record of who approved
what.

## Actions

| Action | Impactful if real | What the simulation records |
|---|---|---|
| Block suspicious IP | yes | each address as `would_block`, or `not_blockable` (loopback, private, link-local, multicast) |
| Disable compromised account | yes | each account as `would_disable` |
| Isolate endpoint | yes | each host as `would_isolate` |
| Collect evidence summary | no | alert and event counts, rules, IPs and accounts; no raw log text |
| Notify analysts | no | the message that would be sent; `delivered: false` |

Impactful steps need approval: a playbook containing one cannot be saved with approval switched off.
Targets are the incident's own IPs or accounts (taken from the incident and its linked alerts), or a fixed
list in the playbook. Parameters are plain values; they are never executed.

## Roles

| You can | viewer | analyst | admin |
|---|---|---|---|
| See playbooks, executions, results | yes | yes | yes |
| Request a run for an incident, run an approved one | | yes | yes |
| Cancel a run | | your own | any |
| Approve or reject a request | | | yes (not your own, by default) |
| Create or edit playbooks | | | yes |

## Writing a playbook (admin)

*Response → Playbooks → New playbook* (or `python -m app.cli seed-playbooks --username <admin>` for three
starter examples; existing names are skipped). Choose the severities and incident statuses it applies to,
add steps, and for each step optionally pick which earlier steps it must follow and a condition (only if
the incident has IPs, has accounts, or is at least a given severity). A step runs only when everything it
follows *completed* and its condition holds; otherwise it is skipped, and its dependents are skipped too.

Saving an existing playbook creates a new version. Runs already requested keep the version they started
with; the execution page shows that version and a short hash of the definition.

## Running one

1. On an incident, open **Simulated response**, pick a playbook and *Request simulated run*. Only
   open, investigating or contained incidents are eligible, and a playbook can have only one active run
   per incident.
2. An administrator opens the execution and approves it, or rejects it with a reason. By default the
   requester cannot approve their own run, so a two-person deployment needs two administrators; on a
   single-administrator deployment set `SOC_RESPONSE_ALLOW_SELF_APPROVAL=true` (the audit trail records
   it).
3. An analyst chooses *Run simulation*. Steps run in order; each shows its status, a reason when
   skipped, an error when failed, and its simulated result.
4. The run ends `completed`, `partially_completed` (some failed, some completed), `failed`, or
   `cancelled`. A failed step does not erase earlier results.

*Cancel* works before a run starts, and while running it stops the run before the next step.
Closing or resolving the incident while a run is in flight stops it the same way.

History appears on the incident's timeline and in its **Simulated response** list; every transition is
in the audit log (`playbook.*`, `response.*`).

## Operations

| Task | How |
|---|---|
| Close out runs left half-way by a restart | automatic at startup, or `python -m app.cli response-recover` (prints `{"recovered": n}`) |
| Tune the stale threshold | `SOC_RESPONSE_STALE_AFTER_SECONDS` (default 300) |
| Allow self-approval | `SOC_RESPONSE_ALLOW_SELF_APPROVAL=true` (default false) |
| Cap active runs | `SOC_RESPONSE_MAX_ACTIVE_EXECUTIONS` (default 200) |

A recovered run shows the interrupted step as failed with "Interrupted" and unstarted steps as cancelled.

## Known limits

- Runs are started by a person; there are no scheduled or alert-triggered playbooks.
- There is no revert, because nothing real changed.
- Executions have no retention policy; they keep IPs and account names that were in the incident.
- Steps run inside the request, which is fine for simulations but not for a future long-running action.
- Targets come from the incident's alerts and are not checked against any identity source. Usernames in
  alerts include names an attacker typed (for example probes for accounts that do not exist on the host),
  so "would disable N account(s)" can count accounts that were never real. The Day 19 lab showed 7 for
  one real victim plus six probed names. This is harmless while every action is a simulation; a real
  action layer would first have to validate targets.
- The simulated `block_ip` never lists private, loopback or reserved addresses as blockable (it reports
  `not_blockable`), so a lab or internal-network demonstration shows "would block 0".
