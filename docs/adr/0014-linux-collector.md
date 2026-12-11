# 0014. Linux authentication log collector

- Status: Accepted (Stages 1-8 implemented; pending review)
- Date: 2026-12-03

## Context

SOC-Lite ingests only structured JSON over `POST /api/v1/ingest/events`. Nothing reads real logs.
Day 12 adds a collector that reads Linux authentication logs and sends normalized events to that
endpoint. Constraints: the platform stays application-independent (ADR-0001, ADR-0003), the
event schema does not change, and the collector is never embedded in FastAPI.

## Decision

A **separate package, `collector/`**, in this repository, run as its own process.

- **Independent of `app`.** It never imports backend code. The only coupling is the HTTP
  contract, guarded by a contract test that validates collector output against the backend's
  `EventIn` where both are installed (CI).
- **Python standard library only at runtime** (`urllib`, `tomllib`, `zoneinfo`, `hashlib`, `re`).
  No third-party runtime dependency means no collector supply chain to audit. Dev tools only:
  pytest, ruff, mypy.
- **No `subprocess`, no shell, no network listener.** It reads files and makes outbound HTTPS
  calls to the configured SOC-Lite URL only.
- **Files only in Day 12.** `/var/log/auth.log` (Debian family) and `/var/log/secure`
  (RHEL family). journald is deferred: it needs `journalctl` (a subprocess) or a native binding,
  and minimal lab containers have no journald, so it could not be verified against authentic
  output.

### Event mapping policy

- Lines with a **real remote IP** (sshd) map to `category=authentication`, action `ssh_login`,
  so the existing `auth.*` rules apply unchanged.
- **Local events** (sudo, PAM for `su`/`login`) map to `category=process`. Their `source_ip` is
  an **explicitly configured `host_ip`**. There is **no automatic fallback to 127.0.0.1**: with
  no valid `host_ip`, the event is counted as `unpublishable_no_host_ip`, reported in metrics and
  logs, and not sent. Rationale: grouping every local failure under one loopback IP would feed
  false positives into IP-grouped authentication rules.
- PAM `sshd:auth` failure lines are suppressed (counted) because sshd's own "Failed password"
  line is the same attempt; emitting both would double count toward thresholds.
- sshd regexes are right-anchored (`from <ip> port <n>` at end of line) so a username crafted to
  look like log syntax cannot forge a different source IP.

### Delivery semantics: at-least-once with safe deduplication

The backend de-duplicates on `(api key, fingerprint)` (unique partial index). The collector
guarantees at-least-once delivery and makes re-delivery harmless by giving every line a
**fingerprint that is stable for that exact line and unique across file generations**.

**Identities**

- `host_id`: random 128-bit id minted once and persisted in `state_dir`. Not the hostname
  (hostnames change and collide). The hostname is sent only as `metadata.host`.
- **File generation**: one contiguous lifetime of log content at a path. A *generation id* is a
  fresh random 128-bit token, minted by the collector, never derived from inode or content.
  A **new generation starts** when any of these is observed:
  1. the path's `(dev, inode)` differs from the tracked one (rename-rotation, replacement);
  2. the file is **shorter than the checkpoint offset** (copytruncate or manual truncation);
  3. the **head hash** (SHA-256 of the first up to 256 bytes at generation start, compared over
     the stored length) no longer matches (inode reuse; truncate-and-regrow between polls);
  4. the **anchor** no longer matches: a hash of the up to 64 bytes ending at the checkpoint
     offset (content rewritten in place or regrown past the offset).
- **Write-ahead rule:** a new generation (id, offset 0, head hash) is persisted *before any line
  is read from it*. A crash and restart therefore reuses the same id for the same lines, so
  replays keep identical fingerprints, while a *new* generation can never reuse an old id.

**Fingerprint** = `lc1:<host_id>:<generation_id>:<byte offset of the line start>`. It fits the
backend pattern `^[A-Za-z0-9._:-]{1,128}$`.

Why not hash the line content: two identical lines in the same second (repeated failed logins
are exactly that) would collide and the second, a legitimate event, would be dropped as a
duplicate. Why not `inode:offset`: inodes are reused and copytruncate keeps the inode, so a new
line at an old offset would be silently dropped. With a per-generation random id, a legitimate
new event at a previously used offset always gets a new fingerprint.

**Commit rule.** The checkpoint offset advances only after the server acknowledges the batch
(`201`, or `207` with every non-rejected event stored or reported duplicate). Crash before the
ack: the lines are re-read and re-sent with the same fingerprints; the server reports
duplicates. At-least-once delivery, effectively-once storage.

**Known limits (documented, not hidden):** deduplication is per API key, so rotating the key
resets it; losing `state_dir` mints a new `host_id` and a `options.from_start` rerun then
re-ingests; a file rewritten in place and regrown past the anchor between two polls with
identical head and anchor bytes is indistinguishable from the original (practically
unreachable for append-only logs).

### Timestamps

The backend requires timezone-aware timestamps and rejects ones more than 5 minutes ahead.

- **RFC 3339 lines** (Debian 12+/Ubuntu 22.04+ rsyslog default) carry their own offset and are
  used as is.
- **Legacy syslog lines** (`Dec  1 10:15:00`) have no year or zone. Each configured source must
  declare `timestamp_timezone` (an IANA zone such as `Europe/Berlin`, or the literal `UTC`).
  There is **no default**: the collector refuses to start without it, and never assumes UTC for
  local-time records.
- **Year**: inferred from a *reference clock*, never guessed. The latest year that does not put
  the instant after the reference (+5 min skew) wins, so a December line read in January belongs
  to the previous year. Three guards stop a plausible-looking wrong year:
  1. A line that would be ahead of the reference by more than 5 minutes but less than 30 days is
     **clock skew or garbage**, not a rollover (a real rollover reads ~11-12 months ahead as
     "this year"), and fails as `timestamp_in_future` instead of being moved back a year.
  2. A line older than 366 days before the reference, or a date that exists in no recent year
     (29 February last seen 2024), fails as `year_unresolvable`.
  3. The reference is `now` for a live tail but must be the **file's modification time** when
     reading content that already existed (`options.from_start`, rotated files); otherwise a December
     2025 file read in 2027 would be silently assigned 2026. The parser takes `reference=` for
     this; the Stage 4 tailer must supply it.
- **DST**: for the ambiguous hour (clocks back) the earlier instant is used and the record is
  flagged `timestamp_ambiguous`. A nonexistent local time (clocks forward) fails as
  `nonexistent_local_time`; it is never shifted to the same wall time in an earlier year.
- **Timezone data**: legacy parsing needs the system tz database (`/usr/share/zoneinfo`; the
  Debian `tzdata` package). With none installed, a named zone is a startup `ConfigError`; the
  literal `"UTC"` needs no database. Verified in `python:3.12-slim` and `-alpine`, and with the
  database removed.
- Results are converted to UTC before sending. Unresolvable timestamps are counted in
  `parse_failures`, never guessed.
- Implemented in Stage 2 (`parsers/timestamps.py`).

### Sensitive data

- `sudo_log_args = false` and `include_raw = false` are the defaults. With them off, only the
  executable path of a sudo command is sent and no raw line is sent.
- Even when enabled, arguments pass through redaction first (`--password=…`, `-p<…>`, tokens,
  `KEY=value` environment assignments, URL credentials) before transmission.
- Logs and metrics never contain API keys, credentials, event content or command text; only
  counters, error classes, offsets and event indices.
- SSH usernames can be mistyped passwords. They are sent (the account-based rules need them);
  the backend truncates to 64 characters. Documented in `docs/security.md`.

### Credentials and configuration

- The API key is **never** a command-line argument or in the TOML file (a TOML `api_key` is a
  hard error). Sources, in order of exclusivity: environment variable
  `SOC_COLLECTOR_API_KEY`, or a key file named by `SOC_COLLECTOR_API_KEY_FILE` / `api_key_file`.
  Both set is an error.
- **Fail closed** on a key file that is a symlink, not a regular file, not owned by the running
  user, or readable by group or others (any bit of `0o077`), or empty/oversized/malformed.
  Error messages never include key content.
- The key is held in a `Secret` wrapper whose `repr`/`str` are redacted.
- HTTPS is required unless the host is a loopback address or `allow_insecure_http = true` is set
  explicitly (needed for the isolated lab network).

## Consequences

- No backend or schema change in Day 12; `source_app` values (`sshd`, `sudo`, `su`,
  `pam`) are fixed by parsers and suit a source `allowed_apps` list.
- The collector depends on a persistent `state_dir`; its loss is safe by default (start at EOF)
  but can duplicate under `options.from_start`.
- Day 13 reuses the tailer, checkpoint and sender for Nginx logs.

## Stage 2 refinements (parsers)

- **Parse results are four-way**: `Parsed`, `Suppressed` (reason), `Ignored` (well-formed, not an
  event we handle) and `Failed` (a reason code only; never log content). Parsing never raises: an
  internal error becomes `Failed(internal_error)` so one line cannot stop the collector.
- **Irrelevant lines are ignored before their timestamp is read**, so cron or kernel lines with
  odd timestamps never inflate failure counters.
- **Duplicate suppression is stateless**: `pam_unix(sshd|sudo|su:auth)` failures are suppressed
  because the program logs the same attempt itself ("Failed password", the sudo failure line,
  "FAILED SU"). Verified on authentic logs: 8 failed passwords produce 8 events, not 16.
- **Forged usernames**: sshd does not escape usernames; a real attempt produced
  `Invalid user root from 203.0.113.9 port 1 ssh2 from 172.20.0.3 port 59066`. Patterns are
  right-anchored so the source IP is the real client, and such records carry
  `suspicious_syntax`. A username over 2048 characters does not match and is reported as
  `malformed_message` (counted, not silently dropped).
- **All regexes are ASCII-only** (`re.ASCII`): `\d` would otherwise accept fullwidth digits.
- **Non-sshd PAM failures with a remote IP** (`rhost=`) are records with a real address; with no
  `rhost` they are local. A hostname `rhost` is `non_ip_source`.
- **`ssh_preauth_close` records exist but may be dropped by the Stage 3 mapping**: each failed
  attempt also logs one, so emitting them doubles event volume for little detection value.
- **Not parsed**: `pam_sss`, `pam_faillock` and other modules, `Received disconnect`, session
  open/close lines. They count as ignored.
- **sudo ambiguity**: the working directory and command are unescaped, so a directory named
  `x ; USER=root ; COMMAND=y` can imitate structure. Such lines are flagged, not trusted.

## Stage 3: event mapping and the verified contract

`mapping.py` turns a parsed record into one `EventIn`-shaped payload. **No backend change was
needed.** The contract was verified against the real code, not the documentation
(`collector/tests/contract/`, run with the backend's environment): the real `EventIn`, the real
`IngestionService.ingest` (per-event validation and `allowed_apps` enforcement), the real
normaliser and **every** registered detection rule, and the backend's real MongoDB unique index.

| Record | category | action | outcome | severity | source_app | source_ip |
|---|---|---|---|---|---|---|
| `ssh_accepted` | authentication | `ssh_login` | success | info (`root`: medium) | `sshd` | remote |
| `ssh_failed` | authentication | `ssh_login` | failure | low | `sshd` | remote |
| `ssh_invalid_user` | authentication | `ssh_invalid_user` | unknown | info | `sshd` | remote |
| `ssh_max_auth` | authentication | `ssh_max_auth_attempts` | unknown | low | `sshd` | remote |
| `ssh_preauth_close` | **not emitted** by default (`emit_preauth_close`) | `ssh_connection_closed` | unknown | info | `sshd` | remote |
| `pam_auth_failure`, remote IP | authentication | `pam_auth_failure` | failure | low | `pam` | remote |
| `pam_auth_failure`, local | process | `pam_auth_failure` | failure | low | `pam` | `host_ip` |
| `sudo_command` | process | `sudo_command` | success | info | `sudo` | `host_ip` |
| `sudo_failure` | process | `sudo_failure` | failure | low (wrong password) / medium (not in sudoers, command not allowed) | `sudo` | `host_ip` |
| `su` success / failure | process | `su` | success / failure | info (to root: low) / low (to root: medium) | `su` | `host_ip` |

- **Unknown outcome is deliberate** for `ssh_invalid_user` and `ssh_max_auth_attempts`: sshd also
  logs "Failed password" for the same attempt, and the authentication rules count failures.
- **Local events** (`category=process`) carry the configured `host_ip` and
  `metadata.source_ip_is_host = true`. Without a `host_ip` they are dropped and counted as
  `unpublishable_no_host_ip`; an address is never invented. Remote events carry `destination_ip =
  host_ip` only when configured.
- **Metadata** (flat, fixed keys): `host` (the log's hostname), `program`, `username`,
  `pid`, `port`, `auth_method`, `target_user`, `tty`, `command`, `failure_reason`, `attempts`,
  `pam_service`, and the flags `invalid_user`, `suspicious_syntax`, `timestamp_ambiguous` (only
  when true). `username` is the key the detection rules read.
- **Fingerprint**: `lc1:<host_id>:<generation_id>:<offset>`, supplied through `LineOrigin` by the
  tailer (Stage 4). Verified against a real unique index: redelivery is stored once; identical
  lines at different offsets and the same offset in a new file generation are all stored.
- **Raw** is off by default. When on, the line passes redaction: for sudo the working directory
  is masked and the arguments removed (unless `sudo_log_args`, then redacted); every line gets
  generic credential redaction and the 8 KiB cap.
- **Detection**: authentication rules read `category=authentication` only, so local events cannot
  reach them (verified across all registered rules). A genuine remote IP in a PAM failure does.
  Authentic capture: 7 failures from the real client yield `auth.repeated_failed_login` for that
  IP only; the address forged inside a username never becomes an entity.

**Known interaction.** `events.high_volume` (enabled by default) counts every category per source
IP (300 events per 60 s). An extreme burst of local events attributed to `host_ip` can raise it;
no authentication rule can. Documented and tested as such.

## Stage 4: tailer, rotation and checkpoints

Modules: `fsutil.py` (safe open), `state.py` (checkpoint store), `tailer.py` (`LogTailer`). No
network, no subprocess, no backend changes.

### Protocol: poll, then commit

`poll()` returns a bounded batch of `TailedLine` (text, `LineOrigin(generation_id, offset)`,
`end` position, reference time) plus notices (never raises for log-file problems).
`commit(position)` records that every line up to `position` has been fully handled (Stage 5:
acknowledged by the server). **The checkpoint only ever advances inside `commit`, and only to a
line boundary that `poll` actually returned.** Anything else raises `ValueError`; a failed write
raises `StateError`, changes nothing and may simply be retried. Reading therefore can run ahead
of the checkpoint (bounded: `MAX_IN_FLIGHT` uncommitted lines, then reading pauses).

### Reading

- Positional chunked reads (`pread`, 64 KiB). A file is never loaded whole; a poll is bounded by
  `max_lines`/`max_bytes`. A line of more than 64 KiB without a newline is cut, flagged
  `truncated`, and the remainder is skipped to the next newline.
- A trailing line without a newline is **not consumed** (it is re-read once complete), so a line
  being written is never split. Exception: when draining a rotated file nothing more will ever be
  written, so the trailing fragment is delivered.
- First run: the start position is the end of the file, moved back to the last newline so a line
  being written is read whole; `options.from_start` reads from 0. A file that appears *after* the
  collector started is entirely new and is read from 0. A checkpoint always wins over both.
- `reference` for legacy timestamps = `min(file mtime, now)`, so an old entry read late gets the
  year it was written in (a December line read in March is not moved to the wrong December).

### Generations and rotation

A generation id is random, minted by the collector, **persisted before any line of it is read**
(write-ahead) and changes only for genuinely different content (inode change, shrink, head hash
or anchor hash mismatch; see "Delivery semantics"). Hashes (head <= 256 bytes, anchor <= 64
bytes before the offset) are computed **at read time per line** and stored in the checkpoint
only when that line is committed, so a rewrite cannot be masked by hashing at commit time.

- **Rename-and-create:** the held descriptor keeps pointing at the renamed file, which is
  *drained* (including a trailing fragment) before anything else. After a restart the rotated
  file is located among logrotate-named siblings (`name.N`, `name-YYYYMMDD`, optional compressed
  suffixes; never `name.bak`) by inode, or by head and anchor hash (<= 64 candidates, regular
  files only, symlinks never followed).
- **Copytruncate:** the file shrank (or its anchor no longer matches); the copy is found by
  content, the unread tail is read from it, then the live file becomes a new generation.
- **Chains:** if several rotations happened between polls or while down, rotated siblings newer
  than the one just drained are read oldest-first as their own generations before the live file.
- **The new generation is persisted only after every line of the old one is committed.** A crash
  at any point resumes the old generation and re-delivers its uncommitted lines.
- **Rotated and also truncated** (copytruncate followed by a rename before the next poll): the
  unread lines exist only in the copy; the held descriptor is checked first. (A regression test
  from the randomised recovery test.)

### Checkpoint file (`state_dir/checkpoint.json`)

JSON, version 1: per source `generation_id, dev, ino, offset, head_len/head_sha256,
anchor_len/anchor_sha256`. Written to a temp file (`O_EXCL|O_NOFOLLOW`, 0600), `fsync`, `rename`
over the target, `fsync` of the directory: a reader sees the old or the new file, never a torn
one. `flock` on `state_dir/lock` refuses a second instance.

| Condition | Behaviour |
|---|---|
| directory is a symlink, not a directory, not owned by euid, group/other writable | `StateError`, nothing touched (a missing directory is created 0700) |
| checkpoint/host-id is a symlink, FIFO, foreign-owned or group/other writable | `StateError` |
| unparsable, wrong shape, NaN/Infinity, too deep, > 1 MiB | quarantined to `checkpoint.json.corrupt`, first-run policy applies, noted |
| older format version | quarantined, reset |
| **newer** format version | `StateError`: fail closed, never overwritten |
| one entry invalid (types, ranges, hash shapes) | that entry dropped, others kept |
| source no longer configured | entry pruned |
| leftover `*.tmp` from a crash | removed on open (a planted symlink is unlinked, not followed) |

### Guarantees

- **No loss, at-least-once:** every line that is in the file when the tailer next reads it is
  delivered at least once, across crashes at any point, rename rotation, copytruncate (copy then
  truncate), replacement, and rotations that happened while the collector was down, **provided the
  rotated file is still on disk and uncompressed**. A randomised test (150 seeds in CI, 3000 run
  during development) of interleaved writes, rotations, lagging commits and hard restarts asserts
  first-delivery order equals write order, nothing missing, and identical fingerprints for every
  redelivery.
- **Duplicates are possible after a crash and are harmless:** same generation, same offset, same
  fingerprint; the backend stores them once.
- **Nothing is lost silently when it can be detected**: every unrecoverable case emits a notice
  (`rotation_gap`, `oversized_line`, `source_*`, `started_at_end`, ...).

### Unavoidable limitations (reported, not hidden)

1. **copytruncate window:** lines written between logrotate's copy and its truncate are lost by
   logrotate itself; no reader can see them.
2. **Compressed or deleted rotated files** cannot be recovered: `rotation_gap`. Retention that
   removes a rotated file before it was read is the same.
3. **A generation with nothing committed has no content fingerprint.** If the collector crashes
   before committing its first line of a generation and the file is then copy-truncated while it
   is down, the copy cannot be matched by content (a rename-rotated file still can, by inode).
   Narrow, and the window closes with the first commit.
4. Truncation **without** a copy (`: > auth.log`) loses what was unread: `rotation_gap`.
5. An oversized line is cut. The "skip the rest" state is in memory: a crash in the middle of one
   yields one extra fragment line after restart.
6. Only the final path component is checked for symlinks (parent directories are
   administrator-controlled; `/var/log` is a symlink on some systems).
7. A lost or corrupt checkpoint falls back to the first-run policy: a gap (default) or duplicates
   (`options.from_start`, deduplicated by the backend).
8. Rotating the API key resets deduplication; losing `state_dir` mints a new `host_id`.

## Stage 5: HTTP sender, retries, metrics

Modules: `sender.py` (one classified HTTP attempt), `retry.py` (backoff, `Retry-After`),
`pipeline.py` (tailer -> parser -> mapper -> sender -> commit), `metrics.py`, `status.py`. Standard
library only. No backend, schema, detection or Compose change. There is still no `run` command and no
service unit; the pipeline is driven by `Pipeline.step()` / `Pipeline.run()` (Stage 6 wires the CLI).

### Architecture

- **`EventSender.attempt(events)`** sends one batch (1-500 events, body at most 900 000 bytes) once to
  `POST <url>/api/v1/ingest/events` with `X-API-Key` and `{"events": [...]}`, and returns a classified
  `AttemptResult`. It never sleeps, retries or touches a checkpoint.
- **`Pipeline`** owns scheduling and commits. `tailer.commit` has exactly one caller
  (`Pipeline._commit`), reached only from an `ACK`.
- **Transport** is injectable (`Transport` protocol). The default `UrllibTransport` uses the platform
  trust store with certificate and host-name verification on, **never follows redirects** (the key
  would travel with them) and caps the response it reads at 256 KiB. There is no setting that
  weakens TLS; `allow_insecure_http` (config, unchanged) is the only way to use plain http to a
  non-loopback host.
- **Confirmation is strict.** Only a `201` whose body accounts for every event as `accepted` or
  `duplicates` (counts add up to the batch, no rejected, no failed) confirms a batch. A `207` never
  does. A response whose body is not valid ingest JSON, has counts that do not add up, or arrives with
  a truncated body (`Content-Length` not met) is not a confirmation.

### Classification and retry policy

| Outcome | Class | Behaviour |
|---|---|---|
| connection refused/reset/closed, DNS, timeout, `408`, `429`, any `5xx`, `207` with `failed > 0` | transient | retry the **same** events, backoff with jitter; `Retry-After` honoured |
| malformed/unparsable 2xx, counts not adding up, unexpected `200/202/204`, TLS verification failure | uncertain | retried like transient, **halt after `max_attempts`** consecutive failures |
| `401`, `403` | permanent | halt immediately (failed logins are audited server-side; probing would add noise) |
| `422`, `207` with `rejected > 0` | permanent | halt: invalid events are never skipped |
| other `4xx`, `3xx` | permanent | halt |
| `413`, or a body over 900 000 bytes | split | halve the batch and retry at once; a single event that is too large halts |

Backoff: `delay = ceiling * (1 - jitter .. 1)`, `ceiling = min(max_delay, base * 2^(n-1))`. A valid
`Retry-After` (integer seconds or HTTP date, capped at `max_retry_after_seconds`) can only lengthen the
wait. Transient failures retry **indefinitely at the capped delay**: after `max_attempts` consecutive
failures the state becomes `stalled` (loud log, status file), nothing is dropped, and the first
success returns to `running`. Configuration (`[retry]`, all validated, `base <= max`):
`max_attempts` 6 (1-50), `base_delay_seconds` 1, `max_delay_seconds` 60, `jitter` 0.5 (0-1),
`max_retry_after_seconds` 300.

### Delivery and checkpoint semantics

1. A poll's events are held in memory until confirmed; **sources are not polled again** while a batch
   is unconfirmed (backpressure). At most one poll (`max_lines`, default 1000) is held, and the
   tailer's own `MAX_IN_FLIGHT` bounds what it reads ahead.
2. After a `201`, the checkpoint advances to the end of the line before the next unsent event (so
   ignored/suppressed lines between events commit with the batch before them). Fingerprints are
   untouched by retries and splits: the events are the same dictionaries.
3. **At-least-once delivery, effectively-once storage** through the backend's `(api key, fingerprint)`
   index. Not exactly-once, and not claimed to be.
4. **Crash after the server accepted a batch but before the checkpoint is written:** the checkpoint is
   unchanged, so the restart re-reads the same lines with the same generation id and offsets, hence
   identical fingerprints; the server answers `duplicates` and stores nothing twice. Verified against
   the real backend and MongoDB index. The same holds if the response is lost (timeout after the
   server stored the batch). A failed checkpoint *write* (`StateError`) is retried without resending.
5. Nothing is discarded to unblock the queue; there is no skip path in Stage 5.

### Permanent errors and operator recovery

A halted pipeline stops reading and sending, keeps every checkpoint where it was, logs the reason
code, and writes `state_dir/delivery_status.json` (0600, atomic) with `state`, `halt_reason`,
`operator_action`, `rejected_fields` (names from the fixed event field vocabulary, never values) and
the metrics snapshot. To recover: fix the cause named in `operator_action` (key or source status,
`allowed_apps`, URL/proxy, server limits), then restart. Everything unconfirmed is re-sent; events the
server already stored come back as duplicates. **No data is lost.** If events can never be accepted
(for example a collector/server version mismatch), the collector stays halted: skipping them would be
deliberate data loss, so it needs an explicit, separately approved operator command (not implemented).

### Metrics

Closed vocabularies only (`metrics.py`); an unknown label folds into `other`; there is no code path
that takes free text, so usernames, addresses, paths, raw lines and keys cannot become a label.
Counters: lines read, records parsed (by kind), suppressed, ignored, parse failures (by reason),
dropped (by reason), queued, sent, duplicate, rejected, batches attempted/accepted, retry attempts,
HTTP responses (by status class `2xx`..`5xx`/`none`), delivery failures (by kind), checkpoint
commits and commit errors, source notices (by kind), rotation gaps, batch splits. Gauges: pending
events, in-flight lines, polling paused, consecutive failures, seconds to next attempt, effective
batch limit. No listener and no monitoring stack: the snapshot goes to the status file and logs.
`flush_interval_seconds` is the idle poll interval; a poll's events are sent immediately.

### Limitations

- Counters are per process and restart at zero; the status file is the latest snapshot only.
- Deduplication is per API key (as before): rotating the key resets it.
- A halted collector does not exit by itself yet (Stage 6 maps `HALTED` to a non-zero exit).
- The 207 rejection hint reports field names only; the server's messages are not logged.

## Stage 6: the operational runner

Modules: `runner.py` (construction, lifecycle, signals, exit codes, preflight), `health.py` (safe status
reading for `status`), and additive changes to `pipeline.py`, `cli.py`, `tailer.py`, `state.py`,
`errors.py`, `sender.py` (one new failure kind) and `metrics.py`. No new dependency, no systemd unit,
no Docker, backend or frontend change. Stage 1-5 parser, mapping, rotation, checkpoint and sender
contracts are unchanged.

### Commands

```
soc-collector check-config --config PATH [--check-sources]
soc-collector run          --config PATH [--log-level debug|info|warning|error]
soc-collector status       (--config PATH | --state-dir PATH)
```

- `check-config` is offline. `--check-sources` adds read-only checks of each log source and of the
  state directory; it never takes the lock, so it is safe beside a running collector.
- `run` runs until stopped. `from_start` is configuration, not a flag.
- `status` is read-only and takes no lock. It reads `delivery_status.json` without following symlinks,
  size-capped, and prints **only whitelisted, validated fields** (never free text from the file; the
  operator instructions come from the program). `--config` only reads `collector.state_dir`, so no
  credentials are needed.
- There is deliberately **no** reset, skip, replay, drop or force-unlock command.

### Lifecycle

**Startup** (fail fast; messages contain no secrets or log content): load config and credentials; open
the state directory and take the `flock` lock; log what the store did (`dir_created`,
`checkpoint_corrupt_reset`, ...); warn if running as root (use a dedicated user in the log-reading
group); check sources; build the pipeline; write the first status (`starting`, then `running`).

Source rule: a configured path that does not exist is allowed (it may appear after rotation) and is
monitored; if all are missing the collector starts and waits. Startup fails (exit 3) only when **no
source is usable and at least one exists but is unusable** (symlink, not a regular file, unreadable).
With at least one usable source it starts and reports the others as problems. Problems and their
recovery appear in the status file (`source_problems`, gauge `sources_with_problems`, counter
`source_recoveries`) and in the log.

**Runtime**: one thread, one poll at a time, so polls never overlap and checkpoints are never committed
concurrently. All Stage 5 behaviour applies (batch limits, backpressure, retries, halts). The loop wakes
at least every 5 s so the status file stays fresh even during a long `Retry-After`.

**Shutdown**: SIGINT, SIGTERM and SIGHUP request a graceful stop (no configuration reload exists). The
handler only sets an event. The pipeline stops before the next source poll and before the next batch.
An in-flight HTTP request is allowed to finish, bounded by `server.timeout_seconds` (default 10 s,
maximum 120 s), and if the server confirms it its checkpoint is committed. During retry backoff the
wait is interrupted at once. Unconfirmed events are abandoned in memory, **never committed**, and logged
as a count; on restart they are re-read with identical fingerprints and the backend de-duplicates. A
**second** signal exits immediately (130 SIGINT, 143 SIGTERM, 129 SIGHUP), which is equally safe for the
same reason. Cleanup order: close the tailers, write the final status, release the lock.

A supervisor's stop timeout must exceed `server.timeout_seconds` plus a few seconds.

### Exit codes

| Code | Meaning | Restart automatically? |
|---|---|---|
| 0 | clean shutdown after SIGINT, SIGTERM or SIGHUP | not needed (or yes) |
| 2 | invalid configuration, credentials or usage | no: fix the configuration |
| 3 | startup failure: unsafe or unusable state directory, newer checkpoint format, no usable source | no |
| 4 | another instance holds the lock | no |
| 5 | **permanent delivery halt** (bad key, rejected events, redirect, mapper error, ...) | **no: a future supervisor must not restart automatically on 5** (every restart repeats the rejected request, and the backend audits each failed authentication) |
| 70 | unexpected runtime failure (cleanup still ran) | yes, with a delay |
| 129/130/143 | forced exit by a second signal | not needed |

`status` exits 0 (ok or cleanly stopped), 1 (degraded), 3 (no usable status file), 5 (halted), 6
(unclean: the process is gone or silent without having stopped cleanly).

**Stays alive:** network errors, timeouts, 429, 5xx, partial storage failure (`stalled` after
`max_attempts`), missing/rotated/unreadable log files, and checkpoint write failures (retried; the
events are safe). **Terminates:** invalid config, unsafe state, lock conflict, permanent halts, a commit
protocol error and unexpected exceptions.

### Mapper exceptions halt, never skip

An unexpected exception while mapping a line halts delivery (`mapper_error`, exit 5). Lines before it
are delivered and committed, lines handled before it (ignored, suppressed) are committed with them, the
failing line and everything after stay **uncommitted**, and no event is sent for them. Only the
exception *type* is logged: messages can quote log content. After the collector is fixed, a restart
resumes exactly at that line. (The parser is isolated separately, as in Stage 2.)

### Status file additions

`process`: `pid`, `started_at`, `version`, `lifecycle` (`starting`, `running`, `stopping`, `stopped`,
`halted`, `failed`), `exit_reason`, `exit_code`; `source_problems`; `counters_scope:
"this_process_only"`. `status` reports `running` with a dead pid or an `updated_at` older than 60 s as
unclean. Metrics stay per process and are not accumulated across restarts: a lifetime total cannot be
kept exact across crashes, and a number that looks exact but is not is worse than none. At startup the
previous status's lifecycle is logged (for example "the previous run did not stop cleanly").

### Logging, files and the lock

- One stderr handler with a fixed format. Exception text is never printed: unexpected failures log the
  exception type and traceback locations only (a message such as an `int()` error can quote a log line).
  The API key, usernames and raw lines never reach the log or the status file.
- `umask 077` during `run`; every file the collector writes is created 0600 and the state directory 0700
  (unchanged checks: owner, not group/other writable, no symlinks).
- The lock is `flock` on `state_dir/lock`, held for the process lifetime and released by `close()` and,
  however the process dies, by the kernel. A stale lock cannot exist. **`state_dir` must be on a local
  filesystem**: `flock` is not reliable on NFS.
- Run as a dedicated service user that can read the logs (for example a member of `adm`); the collector
  warns when it runs as root and does not refuse.

### Limitations

- A halted collector exits; it does not idle. Recovery is fixing the cause and restarting.
- Shutdown can take up to `server.timeout_seconds` while a request is in flight.
- Events that can never be accepted keep the collector halted (no skip command, by decision).
- No configuration reload (SIGHUP stops). No systemd unit, packaging or deployment automation yet.

## Stage 7: validation in a disposable Docker lab

`collector/tests/lab` (opt-in, `pytest -m lab`) runs the collector against real sshd, sudo, su, PAM
and rsyslog on Ubuntu 24.04, Rocky Linux 9 and Rocky Linux 8, delivering over verified TLS (a
temporary lab CA, certificate verification always on) to the real backend code and MongoDB, and
reads every event back through the real API. Lab resources are labeled
`com.soc-lite.lab=collector-day12`, are removed at the end of each run, and the run fails if any
non-lab container, network or volume changed. Full results, the empirical capability minimum, the
failures found and the known gaps are in [day12-collector-lab.md](../day12-collector-lab.md).

Decisions and findings that affect the design record:

- **No collector defect was found by the lab.** Each lab failure was a test or lab defect (see the
  report). The collector's behaviour under a real HTTP 429 (honours `Retry-After`, loses nothing,
  commits only confirmed batches) was observed, not assumed.
- **The collector needs no Linux capability.** It reads logs as an unprivileged user (group `adm`
  or a named ACL) and writes only its own 0700 state directory. The lab targets' own minimum
  capabilities were derived experimentally and are pinned by a test.
- **Real sshd never logs IPv4-mapped IPv6 addresses.** That mapping stays covered by synthetic
  fixtures only; genuine IPv6 coverage is the real `ssh -6` session.
- **Two detection gaps are real, documented and pinned by tests**, not fixed in Day 12: su on the
  RHEL family (util-linux logs only PAM lines) and an aborted sudo prompt (the PAM line is
  suppressed while waiting for a summary that never comes). The second needs a timed hold of the
  suppressed line, a dedup design change; it is recommended as a follow-up, not improvised.

## Stage 8: integration and operations

- **CI.** `.github/workflows/ci.yml` has a `collector` job: ruff, format check, strict mypy, the unit
  and process tests with coverage, and the contract tests against the real backend code and a
  real MongoDB service. `SOC_CONTRACT_REQUIRED=1` turns a missing backend or database into a failure,
  so the job cannot pass by skipping the contract. The Docker lab is not run in CI (about 14 minutes,
  four image builds); it is run by hand before a release.
- **Operational documentation.** `collector/README.md` has a deployment checklist (service user, log
  permissions per distribution, state directory, key file, TLS, `host_ip`) and an example systemd
  unit. The unit is **untested** (the lab has no systemd).
- **Not done, deliberately.** The `ml.run` audit outcome is a backend change on the roadmap for Day 18
  and is outside this ADR. No backend, frontend or Compose change was made in Day 12.

### Remaining before production use

- Verify the systemd unit on a real host; add packaging.
- Decide the aborted-sudo-prompt and RHEL su gaps (above).
- Configuration reload is still absent (SIGHUP stops).

