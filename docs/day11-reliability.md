# Day 11: detection reliability and integration validation

Day 11 was a reliability milestone, not a feature milestone. It exercised the existing detection
and ML scoring pipeline against a real MongoDB under repetition, overlap and failure, fixed the
defects that the tests reproduced, and recorded what is and is not guaranteed. No detection
thresholds, ML thresholds, training, feature extraction or inference behaviour changed, and
automated response remains advisory only.

## What changed

### 1. Alert merging is a compare-and-set on `alerts.version`

`persist_detection` (shared by the rule engine and the ML scorer) reads an open alert, computes the
changes from that copy and writes them back. Before Day 11 the write was guarded only by "still
open", so a worker holding an older copy could overwrite a newer worker's merge: reproduced as
`last_seen` moving backwards, `count` decreasing, severity being downgraded and evidence ids being
dropped.

- `alerts.version` is an integer. `AlertsRepository.update_open(alert_id, changes,
  expected_version)` filters on the alert id, an open status **and** the expected version, and
  increments the version in the same atomic update (`$inc`).
- On a conflict the alert is re-read, `merge_changes` is recomputed against the fresh copy and the
  write is retried, **at most 3 attempts**. Merge semantics are unchanged: counts take the maximum,
  evidence ids are unioned (capped at 100), the time range only widens, severity only escalates.
- If the alert is closed during a retry (including the last one) the result is `suppressed` and the
  alert is left untouched.
- If all 3 attempts conflict, `AlertMergeConflict` is raised and nothing is written. It is never
  reported as a successful merge: the rule engine counts it in `detection_errors`, the ML scorer in
  `persist_errors`, and the next run converges because merges are idempotent.
- `transition` (status changes) and `set_assignee` also increment the version, so every write to an
  alert is visible to a merge that read an older copy. They keep their own status/assignee
  compare-and-set filters.
- **Legacy alerts need no migration.** A missing `version` is treated as 0 (the filter matches
  `0` or absent) and the first write creates the field. The API never returns `version`.
- The version is a counter, not a timestamp, so millisecond precision plays no part.

### 2. Detection failures are visible

- The `detection.run` audit record uses `FAILURE` when `rule_errors + detection_errors > 0`, with
  `rule_errors` and `detection_errors` added to the details. `alerts_created`, `alerts_updated` and
  `detections` stay in the record, so a partial result is visible as such. A completely successful
  run is recorded exactly as before (`SUCCESS`, the same three detail keys). The API response is
  unchanged (it already carried the error counts).
- The structured `detection.run` log line includes `rule_errors` and `detection_errors`.
- `python -m app.cli detect` always prints the full summary JSON. **Exit 0** when both error counts
  are zero; **exit 1** when either is non-zero (alerts already created are kept; a rerun creates only
  what is missing), and exit 1 for database or configuration failures, as before.
- A database failure while reading rules or events raises and is reported (`503` with `Retry-After`
  from the API, audited as a failure); a failure persisting one detection is counted and the run
  continues. No automatic retries were added: inserts converge through the unique fingerprint and
  the next scheduled run is the retry.

### 3. ML alerts keep one consistent explanation

An ML alert's title, description, details, severity reason and `ml` subdocument (score,
contributions, window) now move together and only to a **strictly stronger** score. A weaker or
equal rescore still merges its count, evidence ids and time range, but never overwrites the stronger
explanation, and an alert is never given an explanation of lower severity than it carries. Before
the fix, severity and `details` followed a stronger score while the `ml` subdocument stayed at the
first score. Rule alerts are unaffected.

### 4. ML run startup is reserved atomically

`POST /ml/run` checked the lock, then awaited its audit record, and only then created the task that
takes the lock; a second request in that gap was accepted (`202`) and audited for a run that was then
silently skipped. `MlRuntimeState.starting` is now set synchronously before the audit await:
a request while a run is starting or running gets `409`, so two simultaneous requests give one `202`
and one `409`. The reservation is cleared once the run task owns the lock, or if the audit write
fails, task creation fails or the task is cancelled before it starts. The interval loop yields to a
pending start. Audit-before-run ordering is preserved.

### 5. ML observability and CLI

- The `ml.run` log line includes `persist_errors`.
- `python -m app.cli ml-score` always prints the full summary JSON. **Exit 0** for status `ok`,
  `no_model` or `disabled` with no persistence errors; **exit 1** for `error`, `model_error`,
  `timeout` or `persist_errors > 0`, and for database or configuration failures.

## Verified, no defect found

Overlapping detection runs (two API requests, an API request during a scheduled run, two scheduled loops) behave correctly: a competing
`POST /detection/run` gets `409` and starts nothing, the interval loop skips a tick while a run is in
flight, and the lock is released after success, a database or configuration exception, a partial
failure and cancellation. A rejected `409` is neither audited nor announced on the realtime stream.

## Limitations (read these)

- **The detection and ML locks are process-local `asyncio` locks, not distributed locks.** They
  serialise runs inside one backend process only. SOC-Lite has no cross-process lock.
- **Several backend workers (or the CLI beside the API) can run the same scan at the same time and
  duplicate scan work.** Alert *correctness* across processes rests on the unique fingerprint
  (no duplicate alerts) and the `version` compare-and-set (no stale merges), not on the locks.
- **Heavy contention can exhaust the 3 merge attempts** and surface as `detection_errors` /
  `persist_errors` (or `AlertMergeConflict`); nothing is written in that case and the next run
  converges.
- **No real multi-process concurrency test was performed.** Interleavings were forced
  deterministically inside one process against one MongoDB (a stale snapshot, a competing write
  injected inside `update_open`, gated runs); there was no test with real parallel worker processes.
- The ML-related findings and all ML or drift evaluation figures in this repository are
  **synthetic** where they come from simulated data; the Day 11 tests pin model scores to prove the
  plumbing, not detection accuracy on real traffic.
- The `ml.run` audit record is written when a run is accepted and is not updated with the outcome;
  outcomes are in `GET /ml/status` (`last_run`), the logs and the CLI summary.
- A database failure after a detection run has succeeded (while writing its success audit record)
  returns `503` although the alerts were saved; a rerun is idempotent.
- This is a verified reliability milestone, not a statement of production readiness.

## Test coverage added

All integration tests run against a real MongoDB with one uniquely named database per test, dropped
afterwards (`TEST_MONGODB_URI`, ADR-0005). Failures are injected by patching repository methods;
nothing stops or damages the server. No test uses sleeps for synchronisation.

| File | Tests | Covers |
|---|---|---|
| `tests/integration/test_alert_merge_race.py` (new) | 8 | stale worker vs newer merge for rule and ML alerts, legacy unversioned alerts, closed during retry and on the last attempt, single conflict retried, retry exhaustion, assignee change |
| `tests/integration/test_detection_failure_recovery.py` (new) | 13 | scan/config failure, genuinely partial run, one failed persist, repeated failures, interval loop surviving and recovering, API `503` then success, audit outcome and log fields for clean and failed runs |
| `tests/integration/test_detection_overlap.py` (new) | 9 | overlap between two API requests, an API request and a scheduled run, and two scheduled loops, `409` body, no audit or realtime for a rejected run, lock release after every failure mode and cancellation |
| `tests/integration/test_ml_reliability.py` (new) | 24 | the real `MlScoringService`: repeated scoring, merging, weaker/stronger rescoring, overlap, startup reservation (simultaneous, audit failure, task-creation failure, cancellation), database and persist failures with recovery, log fields, ML/rule independence |
| `tests/integration/test_detection_runner.py` | +3 | `detect` exit codes (clean, detection error, rule error) |
| `tests/integration/test_ml_cli.py` | +2 (8 cases) | `ml-score` exit codes per status and for a tampered model |
| `tests/integration/test_detection_persistence.py` | +1 | an unpersistable merge is a detection error, not a success |

## Final verification (isolated MongoDB, `.env`-free checkout)

- Full backend suite: **1134 passed, 0 failed, 0 skipped** in 906 s (15m06s); baseline at the start
  of Day 11 was 1068 (66 tests added).
- Coverage: **97%** (8194 statements, 197 missed; branch coverage on).
- Ruff check and format clean; mypy clean across 209 source files.
- The backend CI job limit is 20 minutes; a full run takes about 15 minutes locally.

## Follow-up

- A real multi-process contention test (several workers against one MongoDB) to measure how often
  the 3 attempts are exhausted.
- If scan duplication across workers matters operationally, a distributed lock or leader election
  would be a separate design decision; none exists today.
- Optionally record the ML run outcome on its audit trail.
