# 0019. Simulated incident response playbooks

- Status: Accepted
- Date: 2026-12-07

## Context

[ADR-0003](0003-simulated-response-only.md) decided that response is simulated, with a closed action
list and no path that executes commands or calls external systems. Day 17 builds the playbook engine on
top of it: definitions, an approval lifecycle, a run loop, history on incidents, and a UI. The
constraints: no schema migration of existing collections, no multi-document transactions, deterministic
and testable decisions, the existing RBAC and audit systems, and, above all, **no execution path that can
later be made to perform a real action by accident**.

## Decision

### The safety boundary is structural, not a flag

- **Closed registry** (`response/actions.py`). Five actions exist: `block_ip`, `disable_account`,
  `isolate_endpoint`, `collect_evidence`, `notify_analyst`. A definition names an action by enum; there
  is no plugin hook, no import by name, no string that selects code.
- **Pure handlers.** A handler receives validated parameters and a read-only `SimContext` (plain data
  gathered before the run) and returns a dict. It has no database, clock, network or process access in
  its signature, so it cannot do anything but describe.
- **Stamped by the engine.** `simulate()` is the only caller of a handler. It adds
  `simulated: true`, `real_world_effect: "none"` and `action`, and rejects a handler that tries to set
  those keys. The API models declare both as literals, and the frontend schema refuses a response that
  does not.
- **Parameters are data.** Each action has a strict pydantic model (unknown keys rejected). IPs are parsed
  with `ipaddress`, account and host names match a narrow pattern, notification text is plain text with
  control characters rejected, and the text is only ever formatted into a fixed template string. Nothing
  a user supplies is interpreted, evaluated, joined into a command line or used as a path.
- **No future toggle.** There is no `real` mode, setting or environment variable. Adding a real action
  means a new ADR, new code in a new module, and removing the static test below for that module.
- **Enforced by tests:** the `modules/response` package is covered by the no-process/no-network static
  test (extended from [ADR-0003](0003-simulated-response-only.md)); unit tests assert the registry is
  exactly these five actions, every result carries the stamps, a handler cannot override them, and
  command-shaped parameters are rejected.
- Results record what a real tool *would* do and refuse what a real tool would refuse (for example
  loopback and private addresses are reported `not_blockable`). Notification results have
  `delivered: false`. Evidence collection summarises alerts and counts events; it copies no raw log text.
  Results contain no secrets because no handler is given any.

### Definitions

A playbook has a name (unique, case-insensitive), description, `enabled`, applicable severities and
incident statuses (open, investigating, contained only), `requires_approval`, and 1 to 20 ordered steps.
A step has an id (`[a-z][a-z0-9_]{0,31}`), an action, normalized parameters, `depends_on` (earlier steps
only) and an optional condition (`has_ips`, `has_users`, `severity_at_least`). Validation is whole-document
and server-side: duplicate ids, forward or self dependencies (so no cycles), unknown actions, bad
parameters, and `requires_approval: false` together with any impactful step (`block_ip`,
`disable_account`, `isolate_endpoint`) are rejected. Only read-only playbooks may skip approval.

**Versioning.** Each edit increments `version` and recomputes a SHA-256 `definition_hash` over the
canonical JSON of the executable fields. Edits are optimistic (`expected_version` required; a stale one
is a 409). There is no delete: disable a playbook instead, so history always resolves.

**Immutable execution snapshots.** Launching stores a deep copy of the definition and its hash in the
execution. The run uses only that copy, so an edit, a disable or a rename can never change a run that was
requested. The snapshot and hash are returned with the execution.

### Lifecycle

```
pending_approval ─► approved ─► running ─► completed | partially_completed | failed | cancelled
        │               │
        ├─► rejected    └─► cancelled
        └─► cancelled
```

A playbook that needs no approval starts as `approved`. Every move goes through `check_transition` and a
compare-and-set on the stored status, so the first of two racing requests wins and the other gets 409.
Terminal states never change.

- **Request** (analyst): the incident must exist and be open, investigating or contained; the playbook
  must be enabled and apply to the incident's severity and status.
- **Approve / reject** (admin): rejection needs a reason. The requester cannot approve their own run
  (four-eyes) unless `SOC_RESPONSE_ALLOW_SELF_APPROVAL=true`, intended for single-admin deployments; a
  self-approval is then recorded as such in the audit details. A refused self-approval is audited as
  `authz.denied`. The incident is re-validated at approval time.
- **Run** (analyst): a separate permission and endpoint from approval. The incident is re-validated, the
  execution is claimed `approved → running` with a random run token, and steps run in order in the request.
  Before each step the engine checks for a cancel request and that the incident is still runnable;
  otherwise the remaining steps are marked `cancelled`.
- **Cancel** (the requester or an admin): `pending_approval` and `approved` are cancelled at once;
  `running` is cooperative: a flag is set and the run stops between steps (the step in flight finishes).
- **Step decisions** are pure (`engine.decide_step`): a step runs only if every dependency *completed*
  and its condition holds; otherwise it is `skipped` with a machine-readable reason. A step failure is
  recorded (message, no stack) and its dependents are skipped; independent steps still run.
- **Final status** (`engine.final_status`): `cancelled` if stopped; `failed` if something failed and
  nothing completed; `partially_completed` if something failed and something completed; otherwise
  `completed`. Skipped steps do not make a run partial.
- **Failure recovery.** Each step outcome is persisted as it happens (positional update filtered on the
  run token and `running` status, with a heartbeat), so finished steps survive a crash. A run whose
  heartbeat is older than `SOC_RESPONSE_STALE_AFTER_SECONDS` (default 300) is closed out at startup and by
  `python -m app.cli response-recover`: the interrupted step becomes `failed`, unstarted steps
  `cancelled`, the status is derived as above, and `recovered: true` is stored. A run that lost its token
  never overwrites the recovered record.

### Idempotency and concurrency

- A partial unique index on `(incident_id, playbook_id)` where `active: true` makes a second *active*
  execution of the same playbook for the same incident impossible; the loser gets a 409 naming the
  existing reference. `active` is cleared when the execution reaches a final state, so a rejected,
  cancelled or finished one can be requested again.
- Run claiming, approval, rejection and cancellation are single-document compare-and-set updates.
- References (`RSP-000001`) come from an atomic counter; gaps are possible after a failed insert.
- A cap (`SOC_RESPONSE_MAX_ACTIVE_EXECUTIONS`, default 200) bounds active executions.

### Incident integration, audit and RBAC

Executions store `incident_id` and `incident_reference`. The incident timeline gets history entries
(`response_requested`, `response_approved`, `response_rejected`, `response_cancelled`,
`response_finished`, each carrying `simulated: true`); incident and alert records are never modified by a
run, so alert history is untouched. Audit actions: `playbook.create`, `playbook.update`,
`response.request`, `.approve`, `.reject`, `.cancel`, `.run`, `.finish`, `.recover`. Audit details hold
references, counts and statuses, never step results or target lists (and the audit writer drops
sensitive-looking keys regardless).

| Permission | Role |
|---|---|
| Read playbooks, executions, the action catalog | viewer |
| Request a run, run an approved execution, cancel your own | analyst |
| Approve or reject, create or edit playbooks, cancel anyone's | admin |

The role is checked by a route dependency on every endpoint (denials are audited as `authz.denied`); the
service re-checks ownership and four-eyes. The RBAC inventory test enumerates every OpenAPI operation.

## Alternatives considered

- **A general workflow framework (DAG engine, retries, timers, parallel branches).** Rejected: more
  surface to get wrong and no requirement. Ordered steps with earlier-only dependencies are enough, and
  make cycles unrepresentable.
- **A background worker or queue to run steps.** Rejected for now: simulated steps take milliseconds and
  run in the request, which keeps failure handling simple. The persisted-step and stale-run design would
  carry over to a worker.
- **One mutable playbook referenced by id from executions.** Rejected: an edit would rewrite history.
- **Storing results on a separate collection.** Rejected: a step list is small and bounded, and one
  document keeps compare-and-set atomic.
- **Real actions behind a feature flag.** Rejected, as in ADR-0003.

## Consequences

- The Response page, playbook editor, approval view and incident response card are all labelled
  *Simulated*; every execution says so in its data as well.
- Nothing about this feature can change a firewall, account, host or mailbox. A real integration would be
  a new, separately reviewed module.
- Limits: no scheduled or event-triggered playbooks (a person requests every run); no revert action
  (nothing real was changed to revert); steps run inside one request, so a very long future action would
  need a worker; executions have no retention policy yet.
