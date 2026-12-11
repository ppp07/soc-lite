# 0009. Detection engine: scoped decisions

- Status: Accepted
- Date: 2026-11-29

## Context

Day 6 adds rule-based detection over stored events and persistent alerts. The Day 1 designs
([ADR-0007](0007-mitre-attack-mapping.md), [database-schema.md](../database-schema.md),
[api.md](../api.md)) assumed richer events (`user`, `source`, `http` objects) than Day 5 stores
([ADR-0008](0008-day5-backend-core-decisions.md)), and planned a seeded `detection_rules`
collection and an event bus.

## Decision

1. **Rules use only fields that exist.** Events have `timestamp`, `category`, `action`,
   `outcome`, `severity`, `source_ip`, `destination_ip`, `source_app` and free-form `metadata`.
   There is no account or HTTP status field, so two optional `metadata` keys are documented as
   conventions: `username` (account name) and `status_code` (HTTP status). Rules that need
   an account (`auth.multiple_source_ips`, `auth.unusual_source_ip`) ignore events without one;
   the others work from IP, category and outcome alone. No schema change was made.
2. **`action` is free-form, so rules key on category and outcome.** A failed authentication is
   `category=authentication` and `outcome=failure`. Logouts and denials are recognised by small,
   configurable marker lists (`Vocabulary` in `normalization.py`), not hard-coded action names.
3. **Normalization is an in-memory view.** Stored events are never rewritten. Enrichment is
   limited to what the event itself supports (IP scope via the standard library, the optional
   metadata keys above). No GeoIP or reputation data. Malformed documents are skipped and
   counted, never fatal.
4. **Rules are pure.** `Rule.evaluate(events, params, now)` does no I/O and is unit-tested
   without a database. Orchestration, persistence and HTTP live in `service`, `repository` and
   `router`. A rule that raises is logged and skipped; the others still run.
5. **Thresholds, windows and severity are configuration.** Each rule has a bounded pydantic
   params model. Severity is a ladder of "at least N events -> severity" tiers; the matching tier
   is written into the alert as `severity_reason`. Defaults live in code. `detection_rules`
   stores only overrides (`enabled`, validated `params`, `updated_by/at`); an absent document
   means defaults, and invalid stored params fall back to defaults. This replaces the Day 1
   plan to seed full rule documents.
6. **MITRE mapping is separate data** (`mitre.py`, ATT&CK Enterprise v20.1). Only mappings
   we can justify are made (T1110 Brute Force; T1078 Valid Accounts with Initial Access).
   `auth.repeated_failed_login`, `events.high_volume` and `access.repeated_denied` are explicitly
   unmapped with a reason. The mapping is copied onto each alert when it is created.
7. **Deduplication.** The fingerprint is `sha256(rule | entity | epoch-aligned window bucket of
   first_seen)` with a unique index. Before inserting, a detection whose time range overlaps or
   abuts an existing alert for the same rule and entity is merged into it (evidence unioned and
   capped at 100 ids, range widened, count = max seen, severity only escalates). Merging touches
   open alerts only; if an analyst already closed the matching alert, the activity is suppressed
   and not re-raised. A lost insert race falls back to merging.
8. **Triggering without an event bus.** There is no bus yet (ADR-0002 is still future work), so
   evaluation is pull-based: `POST /detection/run` (admin), `python -m app.cli detect`, and an
   opt-in in-process loop (`SOC_DETECTION_INTERVAL_SECONDS`, default `0` in code, `60` in
   Compose). Each run re-evaluates `window + SOC_DETECTION_LOOKBACK_SLACK_SECONDS` of history;
   re-evaluation is harmless because of (7). One run at a time per process (a lock).
9. **No remediation.** The engine writes alerts and nothing else; the package is covered by the
   no-process/no-network static test from ADR-0003.
10. **Alerts are read-only over the API for now.** Status changes, assignment and comments
    belong to the alerts-lifecycle milestone (roadmap Days 19-20).

## Consequences

- Analysts see why an alert fired (severity reason, thresholds in force, evidence events,
  ATT&CK context where one applies).
- Account-based detections are only as good as the collectors' `metadata.username`.
- `unusual_source_ip` alerts once per new (account, IP) pair; its baseline is stored events
  only, so retention (`SOC_EVENT_RETENTION_DAYS`) bounds how far back "known" reaches.
- A scan loads at most `SOC_DETECTION_MAX_EVENTS_PER_SCAN` events (newest first) and reports
  truncation; a flood larger than that can hide older activity inside the lookback.
- The merged alert `count` is approximate for very long attacks (max of per-run counts).
- Event-time evaluation means events that arrive later than the lookback are not detected. *(Partly superseded: a later late-arrival path also evaluates events stored within `SOC_DETECTION_LATE_INGEST_WINDOW_SECONDS` whose event time is up to `SOC_DETECTION_LATE_MAX_AGE_SECONDS` old, for the standard-profile rules; see [detection-rules.md](../detection-rules.md).)*
- A rule that needs complete history (`auth.unusual_source_ip`, whose baseline is the oldest
  data in the scan) is **skipped** when its scan is truncated, instead of raising false
  "new IP" alerts; the run reports `rules_skipped_incomplete_history`.
- Scheduled (loop/CLI) runs are not written to the audit log; only admin-triggered runs
  (`detection.run`, success or failure) are. Rule changes are always audited.
- Two admins editing the same rule at once can overwrite each other's parameter change
  (last write wins; each change is audited).
- If several alerts overlap one detection, an open alert is always preferred over a closed one;
  an alert with an unrecognised stored `status` is treated as closed and left untouched.
- `success_after_failures` counts only failures that precede the success. A success inside a
  burst is detected; one before the threshold-th failure is not.
- `updated_by` on a rule is the editing user's internal id, visible to viewers.

## Alternatives considered

- **Add `user`/`http` fields to events now:** schema change and migration with no parser to
  fill them; deferred to the parsing milestone (ADR-0008 #5).
- **Evaluate in the ingest request:** couples the collector's latency to detection and
  makes rule bugs affect ingestion. A separate run keeps ingestion simple.
- **Store full rule documents seeded at startup:** a second source of truth for defaults that
  can drift from code.
- **Time-bucket-only deduplication:** a burst straddling a bucket boundary would alert twice.
