# Collectors

This page describes every component that reads logs and sends events to SOC-Lite, what each one
does, how to run and verify it, and where it stops. Everything here was checked against the source
in `collector/` (package `soc_collector`), its tests, and the Day 12, 13 and 19 reports. Where a
claim rests only on a lab report and could not be re-checked from the code, it says so.

Related pages: [architecture.md](architecture.md), [setup.md](setup.md),
[configuration.md](configuration.md), [api-reference.md](api-reference.md),
[detection-rules.md](detection-rules.md), [alerts-and-incidents.md](alerts-and-incidents.md),
[security.md](security.md), [integrations.md](integrations.md) (source registry and the generic
HTTP contract), [aporia-integration.md](aporia-integration.md) and
[ecommerce-integration-contract.md](ecommerce-integration-contract.md). Design records:
[ADR-0014](adr/0014-linux-collector.md) (Linux authentication) and
[ADR-0015](adr/0015-nginx-collector.md) (Nginx). Lab evidence: [day12-collector-lab.md](day12-collector-lab.md),
[day13-nginx-lab.md](day13-nginx-lab.md), [day19-demonstration-report.md](day19-demonstration-report.md).

## 1. Overview

SOC-Lite ingests only structured JSON over `POST /api/v1/ingest/events`. The **collector** is one
separate program (`soc-collector`, directory `collector/`) that reads log **files**, parses them,
turns each interesting line into one event and delivers events to that endpoint.

- A separate process. It is not part of the FastAPI backend and never imports backend code. The only
  coupling is the HTTP contract, guarded by contract tests (`collector/tests/contract`) that run the
  collector's output through the real backend `EventIn`, ingestion service and detection rules.
- Python standard library only at runtime (`dependencies = []`, Python `>=3.12`). No `subprocess`, no
  shell, no network listener. It reads files and makes outbound HTTP(S) calls to the one configured URL.
- One process handles several log files. Each `[[sources]]` entry has a `kind`: `auth`,
  `nginx_access` or `nginx_error` (at most 32 sources). The `auth` kind covers sshd, sudo, su and PAM
  in one log; so "the Linux collector" and "the Nginx collector" are two groups of source kinds in the
  same program, sharing the tailer, checkpoint, sender and CLI.

### Implementation status

| Capability | Status | Evidence and caveats |
|---|---|---|
| Linux authentication log: **sshd** (accepted, failed, invalid user, max attempts; pre-auth close opt-in) | IMPLEMENTED | `parsers/sshd.py`; real OpenSSH 8.0 (Rocky 8), 9.x (Ubuntu 24.04, Rocky 9) in the Day 12 lab |
| Linux authentication log: **sudo** (command, failure summaries) | IMPLEMENTED | `parsers/sudo.py`; lab. One gap: an aborted prompt leaves no event (below) |
| Linux authentication log: **PAM** `pam_unix` authentication failures | IMPLEMENTED | `parsers/pam.py`; only for services without their own companion line (console login, ftp, cron...). Other PAM modules are not parsed |
| Linux authentication log: **su** | PARTIALLY IMPLEMENTED | Debian-style lines work. util-linux `su` on the RHEL family writes only PAM lines, which are suppressed, so **su produces no event on Rocky** (pinned by a lab test) |
| Nginx **access** log (`combined`, `common`, custom `log_format`) | IMPLEMENTED | `parsers/web_access.py`, `webformat.py`; real nginx 1.24.0 and 1.20.1 in the Day 13 lab. Default emits only status >= 400 |
| Nginx **error** log | IMPLEMENTED | `parsers/web_error.py`; same lab. Requires `timestamp_timezone` |
| Delivery engine: tailing, rotation, crash-safe checkpoints, retry with backoff, 207 handling, idempotent fingerprints | IMPLEMENTED | `tailer.py`, `state.py`, `pipeline.py`, `sender.py`; unit, process, contract and lab tests |
| CLI `check-config`, `run`, `status`; status file; exit codes | IMPLEMENTED | `cli.py`, `runner.py`, `health.py`; section 12 |
| Rotation recovery when the collector was down across **two** rotations, or logrotate compressed the file | PARTIALLY IMPLEMENTED | Detected and reported as `rotation_gap`; the data in a compressed or deleted file is lost, and readable intermediate rotated files are also skipped (section 5) |
| systemd service | PARTIALLY IMPLEMENTED | An example unit is in `collector/README.md`; validated on Day 29 in an Ubuntu 24.04 container running systemd as PID 1 (start, restart on failure, halt on exit 5, clean stop). Not validated on a VM, Rocky/SELinux or journald-only hosts |
| Docker image / Compose service for the collector | PLANNED-UNSUPPORTED | None exists. `collector/lab/images` are disposable lab targets, not a product image |
| journald | PLANNED-UNSUPPORTED | Explicitly not read: files only (README, ADR-0014: needs `journalctl` or a binding) |
| Syslog network receiver (UDP/TCP 514) | PLANNED-UNSUPPORTED | Nothing listens. The source kind `syslog_forwarder` is a label only |
| Nginx JSON log format, `escape=none` logs, `$http_cookie`/`$http_authorization` variables | PLANNED-UNSUPPORTED | Rejected at startup or not parsed (ADR-0015) |
| Apache, HAProxy, Windows event logs, containers/Kubernetes, cloud audit logs, EDR/firewall, Filebeat/Fluent Bit/Logstash/Vector adapters | PLANNED-UNSUPPORTED | No code anywhere in the repository. `docs/integrations.md` states these are "not implemented and not tested" |
| Configuration reload | PLANNED-UNSUPPORTED | `SIGHUP` stops the collector, it does not reload |
| Packaging (wheel, deb, rpm), PyPI | PLANNED-UNSUPPORTED | Install is `uv sync` from the repository |

### Collector versus integration

A **collector** reads log files that something else wrote and has parsers for them. An
**integration** is an application that already produces structured events and calls the ingest
endpoint itself. There is exactly one collector program in the repository (above). The APORIA e-commerce
web application is an integration: it registers a source of kind `generic_http`, uses its own API key and
`POST`s events directly. No collector code is involved. The `kind` of a registered source
(`generic_http`, `agent`, `syslog_forwarder`, `webhook`, `other`) is a descriptive label only and
enables no behaviour; there is no `nginx` or `linux_auth` kind, so the collectors are normally
registered as `generic_http` or `agent`. See [integrations.md](integrations.md),
[aporia-integration.md](aporia-integration.md) and
[ecommerce-integration-contract.md](ecommerce-integration-contract.md).

## 2. Supported platforms and requirements

- **Runtime:** Python 3.12 or newer, standard library only. The code uses POSIX facilities (`flock`,
  `pread`, `O_NOFOLLOW`), so it is a Linux/POSIX program. (`--help` and `check-config` also run on
  macOS, but nothing else is tested there and it is not supported.)
- **Tested distributions (Docker lab, real services, no mocks of the log writers):** Ubuntu 24.04
  (OpenSSH 9.6, nginx 1.24.0), Rocky Linux 9 (`sshd-session`, nginx 1.20.1), Rocky Linux 8 (OpenSSH
  8.0p1). Not tested: other distributions, non-glibc systems, systemd service behaviour, journald,
  multi-GB logs, clock steps, NFS state directories (unsupported).
- **Time zone data:** a named `timestamp_timezone` needs the system tz database
  (`/usr/share/zoneinfo`). Without it startup fails with a configuration error; the literal `"UTC"`
  needs none.
- **State directory:** must be on a **local** filesystem (the single-instance lock is `flock`, not
  reliable on NFS).

## 3. Log sources and permissions

| `kind` | What it reads | Typical path |
|---|---|---|
| `auth` | rsyslog-style authentication log: sshd (`sshd` and OpenSSH 9.8+ `sshd-session`), sudo, su, `pam_unix` | `/var/log/auth.log` (Debian/Ubuntu), `/var/log/secure` (RHEL family) |
| `nginx_access` | nginx access log | `/var/log/nginx/access.log` |
| `nginx_error` | nginx error log | `/var/log/nginx/error.log` |

journald is **not** read. If a host has no file-based auth log (a journald-only system without
rsyslog), this collector has nothing to read.

### Required permissions and capabilities

- **No capability and no root.** The collector process was measured holding no capabilities
  (`CapInh/Prm/Eff/Amb` all zero, uid 2000) in the Day 13 lab. Running as root is allowed but logs a
  warning (`check-config` prints one too). Use a dedicated unprivileged user.
- **Read access to the log, not write.** Debian/Ubuntu: add the service user to group `adm`
  (auth log is `syslog:adm 0640`; nginx logs are `www-data:adm 0640`). RHEL family: `/var/log/secure`
  is root-only, so grant a named ACL, for example `setfacl -m u:soc-collector:r /var/log/secure`
  (survives logrotate with `create`, tested on Rocky 9).
- **Rocky nginx logs** need more, because `/var/log/nginx` is `root:root 0711` (cannot be listed, and the
  collector lists the directory to find rotated siblings) and logrotate re-creates logs as
  `nginx:root 0640`. Use ACLs with a default entry
  (`collector/lab/images/nginx-common/grant-collector-read.sh`, verified after a real logrotate):
  ```sh
  setfacl -m  u:soc-collector:rx /var/log/nginx
  setfacl -d -m u:soc-collector:r /var/log/nginx
  setfacl -m  u:soc-collector:r /var/log/nginx/*.log*
  ```
- **Write access** only to its own `state_dir` (mode 0700, owned by the service user).
- **Network:** outbound HTTP(S) to `server.url` only.
- Capabilities listed in the lab reports (`CHOWN`, `SETUID`, ...) are what the *lab's sshd, sudo and
  nginx containers* needed under `cap_drop ALL`. They are not requirements of the collector.
- Only the final path component of a log path is checked: a symlink as the log file, or a path that is
  not a regular file, is refused (`symlink`, `not_regular`). Parent directories are
  administrator-controlled.

## 4. Configuration

A TOML file passed with `--config`. Unknown keys anywhere are an error. A key named `api_key` anywhere is
a hard error: the key is never in the file. Minimal example (placeholders only):

```toml
[server]
url = "https://soc.example.org"

[collector]
state_dir = "/var/lib/soc-collector"
host_ip = "203.0.113.10"        # this host's real address

[[sources]]
path = "/var/log/auth.log"
timestamp_timezone = "Europe/Berlin"
```

`collector/config.example.toml` is the commented template. Validation happens in
`collector/src/soc_collector/config.py`; a failure exits with code 2 and a message that never contains a
credential.

### `[server]` (required table)

| Key | Default | Validation |
|---|---|---|
| `url` | required | `http` or `https` URL with a host; no credentials, query or fragment; plain `http` only to `localhost`/loopback unless `allow_insecure_http = true`. A trailing `/` is removed; the collector appends `/api/v1/ingest/events` |
| `api_key_file` | unset | non-empty string. See "API key" below |
| `allow_insecure_http` | `false` | boolean. The only way to use plain http to a non-loopback host (isolated networks only) |
| `timeout_seconds` | `10` | number, 1 to 120. Also bounds shutdown (an in-flight request is allowed to finish) |

### `[collector]` (required table)

| Key | Default | Validation |
|---|---|---|
| `state_dir` | required | absolute path, no `..`. Created with mode 0700 by `run` if missing (its parent must exist) |
| `host_ip` | unset | IP address that is not unspecified, multicast or loopback. **No automatic fallback.** Without it, local events (sudo, su, local PAM, client-less nginx errors) are dropped and counted as `unpublishable_no_host_ip`. When set, remote events also carry it as `destination_ip` |

### `[options]` (optional)

| Key | Default | Validation / meaning |
|---|---|---|
| `sudo_log_args` | `false` | boolean. `false`: only the executable of a sudo command is sent. `true`: arguments are sent after redaction |
| `include_raw` | `false` | boolean. `true`: send the (redacted) original line as `raw` |
| `batch_size` | `100` | whole number, 1 to 500. Maximum events per HTTP request. Must not exceed the server's `SOC_INGEST_MAX_BATCH_SIZE` (default 500) |
| `flush_interval_seconds` | `2.0` | number, 0.1 to 60. Idle poll interval of `run`. Events are sent as soon as they are read, not held for a batch to fill |
| `from_start` | `false` | boolean. `true`: on the first run of a source with no checkpoint, read existing content from byte 0. A checkpoint always wins |
| `emit_preauth_close` | `false` | boolean. `true`: also send "connection closed before auth" events (doubles volume per failed attempt) |

### `[retry]` (optional)

| Key | Default | Validation |
|---|---|---|
| `max_attempts` | `6` | whole number, 1 to 50: consecutive failures before a transient failure shows as `stalled`, or an uncertain one halts |
| `base_delay_seconds` | `1` | 0.05 to 300; must not exceed `max_delay_seconds` |
| `max_delay_seconds` | `60` | 1 to 3600 |
| `jitter` | `0.5` | 0 to 1. Each delay is drawn from `[ceiling x (1 - jitter), ceiling]` |
| `max_retry_after_seconds` | `300` | 1 to 3600. Upper bound on honouring a server `Retry-After` |

### `[[sources]]` (at least one, at most 32; each `path` only once)

| Key | Default | Validation |
|---|---|---|
| `path` | required | absolute path, no `..` |
| `kind` | `"auth"` | one of `auth`, `nginx_access`, `nginx_error` |
| `timestamp_timezone` | **required for `auth` and `nginx_error`; no default** | IANA zone name (e.g. `Europe/Berlin`) or the literal `"UTC"` (only if the host logs in UTC). **Rejected** for `nginx_access` (its times carry their own offset) |
| `log_format` | `"combined"` | `nginx_access` only (rejected for other kinds). `"combined"`, `"common"`, or a `log_format` template string (see section 8) |

### `[web]` (optional; one table for all nginx sources)

| Key | Default | Validation / meaning |
|---|---|---|
| `emit` | `"errors"` | `"errors"` or `"all"`. `errors`: status >= 400 and requests nginx could not parse. `all`: every request (will exceed the ingest rate limit on a busy site) |
| `error_min_level` | `"warn"` | one of `debug, info, notice, warn, error, crit, alert, emerg`. Error-log lines below it are counted, not sent |
| `include_query` | `true` | boolean. `false` drops the (redacted) query string from events |
| `auth_paths` | `[]` | list of at most 64 paths, each starting with `/`, no spaces, at most 256 characters; `*` only as the last character, `?` not allowed. Failures on these paths become `authentication`/`web_login` events |
| `auth_failure_statuses` | `[401, 403]` | non-empty list of integers 400 to 599. 403 may be authorization, not a bad password |

### API key

The key is never a command-line argument and never in the TOML file. Provide **exactly one** of:

1. environment variable `SOC_COLLECTOR_API_KEY` (the key itself); or
2. a key file named by environment variable `SOC_COLLECTOR_API_KEY_FILE`, or by `server.api_key_file`.

Setting the inline variable together with any file setting is an error. If both file settings are
present, the environment variable wins. A key file must be: not a symlink, a regular file, owned by the
user running the collector, with no group or other permission bits (`chmod 600`), at most 1024 bytes,
ASCII; one trailing newline is removed. The key must be 16 to 128 characters of `A-Za-z0-9_-` (SOC-Lite
keys, shaped `soclite_<8 hex>_<43 chars>`, fit). The value is held in a wrapper whose `repr`/`str` print
`Secret(***)`, and it is sent only in the `X-API-Key` request header.

The SOC-Lite side needs: an API key with scope `ingest:write`, bound to an **active** source whose
`allowed_apps` (if set) lists every `source_app` the collector sends. `check-config` prints that list:
`sshd, sudo, su, pam` for `auth` sources and `nginx` for nginx sources. (ADR-0014 mentions a `login`
value; the code never emits it.)

## 5. Collection mechanism

One thread, one poll at a time, source by source. Per source the `LogTailer`:

- **Reads** with positional chunked reads (64 KiB); a file is never loaded whole. A poll is bounded to
  1000 lines or 1 MiB (internal defaults, not configurable). Reading pauses when 50 000 lines are
  uncommitted.
- **Never consumes a trailing line without a newline**; it is re-read when complete, so a line being
  written is never split. (A rotated file being drained is the exception: nothing more will be written.)
- **Cuts** a line of more than 64 KiB without a newline (notice `oversized_line`) and skips to the next
  newline. Parser limits are stricter: 8192 characters for `auth` lines and 16 384 for nginx; longer
  lines are counted as `line_too_long` failures.
- **Startup position.** With a checkpoint for that path: resume there. Without one: the end of the file,
  moved back to the last newline (notice `started_at_end`, logged as a warning), or byte 0 when
  `options.from_start = true` (notice `started_at_beginning`). A file that does not exist at startup and
  appears later is entirely new and is read from byte 0.
- **Checkpoint** (`state_dir/checkpoint.json`): per source path, a random *generation id*, `dev`, `ino`,
  committed byte `offset`, and SHA-256 hashes of the first 256 bytes and of the 64 bytes before the
  offset. Written atomically (temp file, `fsync`, rename, directory `fsync`), mode 0600. It advances
  **only after the server confirmed the events** (at-least-once delivery, effectively-once storage).
- **Generations and rotation.** A new generation starts when the path holds a different file (rename
  rotation, replacement), the file is shorter than the checkpoint (copytruncate), or the head/anchor
  hashes no longer match. The new generation is persisted before any of its lines are read. Unread data of
  the old generation is drained first, from the held descriptor (live rotation) or from a rotated sibling
  found by inode or content (restart, copytruncate). Siblings must be logrotate-named
  (`auth.log.1`, `auth.log-20261203`, `auth.log.20261203`); `auth.log.bak` is never treated as a log.
  Compressed siblings (`.gz`, `.bz2`, `.xz`, `.zst`, ...) are **never read**.
- **Missing, unreadable, symlinked, non-regular or erroring sources** do not stop the collector. They are
  reported (notices `source_missing`, `source_unreadable`, `source_symlink_rejected`,
  `source_not_regular`, `source_io_error`; status `source_problems`) and the collector resumes when the
  file is usable again (counter `source_recoveries`).
- **State files** in `state_dir`: `checkpoint.json`, `host_id` (random 128-bit id minted once, not the
  hostname), `lock` (`flock`; a second instance exits with code 4), `delivery_status.json`. A damaged
  checkpoint is moved to `checkpoint.json.corrupt` and the first-run policy applies (a note is logged); a
  checkpoint written by a **newer** format version, or state owned by someone else or writable by group
  or others, is a startup failure (code 3). Leftover `*.tmp` files are removed on open. If `state_dir` is
  lost a new `host_id` is minted, so a `from_start` rerun re-ingests.

Known limits of the mechanism: lines written between logrotate's copy and truncate under `copytruncate`
are lost by logrotate itself; truncation without a copy (`: > auth.log`) loses what was unread; if the
checkpointed generation is gone (typically logrotate ran **twice** while the collector was down, so the
file was compressed or deleted), a `rotation_gap` is reported, the data in it is unrecoverable and the
tailer starts the current file from its beginning, so readable intermediate rotated files are skipped
too (measured on both nginx distributions: 5 of 5 lines after the gap not delivered). Keep downtime
shorter than one rotation period.

## 6. Linux authentication parsing

Dispatch (`parsers/line.py`): the line needs an RFC 3339 timestamp (`2026-12-11T10:15:01.123456+01:00`,
the rsyslog default on Debian 12+/Ubuntu 22.04+) or a legacy `Mmm dd hh:mm:ss` stamp, then
`<host> <program>[pid]: <message>`. A message beginning `pam_` goes to the PAM parser; program `sshd` or
`sshd-session` to sshd; `sudo` to sudo; `su` to su. Anything else is *ignored* (counter
`lines_ignored`). Timestamps are read only for lines that produce an event, so unrelated lines never
count as failures.

| Source line (message part) | Record | Event `action` / `outcome` |
|---|---|---|
| `Accepted <method> for <user> from <ip> port <n> ssh2[: key fingerprint]` | `ssh_accepted` | `ssh_login` / success (severity `medium` for root, else `info`) |
| `Failed <method> for [invalid user ]<user> from <ip> port <n> ssh2` | `ssh_failed` | `ssh_login` / failure, `low` |
| `Invalid user <user> from <ip> port <n>[ ssh2]` | `ssh_invalid_user` | `ssh_invalid_user` / unknown, `info` (not a failure: sshd also logs "Failed password" for the same attempt) |
| `[error: ]maximum authentication attempts exceeded for ... [preauth]` | `ssh_max_auth` | `ssh_max_auth_attempts` / unknown, `low` |
| `Connection closed by [authenticating\|invalid user <u> ]<ip> port <n> [preauth]` (also `Disconnected from`, `Connection reset by`) | `ssh_preauth_close` | `ssh_connection_closed`; **dropped** unless `emit_preauth_close` |
| sudo `<user> : [TTY=..; ]PWD=.. ; USER=<target> ; COMMAND=<cmd>` | `sudo_command` | `sudo_command` / success, `info` |
| sudo `<user> : N incorrect password attempt(s) ; ...`, `user NOT in sudoers`, `command not allowed`, `a password is required` | `sudo_failure` | `sudo_failure` / failure; `failure_reason` `incorrect_password`, `not_in_sudoers`, `command_not_allowed`, `password_required`; severity `medium` for the second and third, else `low` |
| su `(to <target>) <user> on <tty>`, legacy `Successful su for <t> by <u>` | `su_success` | `su` / success (`low` to root, else `info`) |
| su `FAILED SU (to <t>) <user> on <tty>`, legacy `FAILED su for <t> by <u>` | `su_failure` | `su` / failure (`medium` to root, else `low`) |
| `pam_unix(<service>:auth): authentication failure; ... rhost=<ip> user=<u>` for services other than sshd, sudo/sudo-i, su/su-l | `pam_auth_failure` | `pam_auth_failure` / failure, `low` |

Suppressed, not sent (counter `lines_suppressed`): `pam_unix` authentication failures of the services
`sshd`, `sudo`/`sudo-i` and `su`/`su-l`, because the program logs the same attempt itself and counting
both would double failures against rule thresholds (8 failed passwords produce 8 events, not 16).

Ignored: everything else, including PAM session open/close lines, `pam_unix` types other than `auth`,
`check pass; user unknown`, `Received disconnect`, other PAM modules (`pam_sss`, `pam_faillock`) and other
programs.

Failed parses (counter `parse_failures`, label is a reason code only, never log content): `line_too_long`,
`not_syslog`, `bad_timestamp`, `timestamp_in_future` (more than 5 minutes ahead), `year_unresolvable`,
`nonexistent_local_time` (DST gap), `malformed_message` (a relevant line whose fields do not match, e.g.
a username over 2048 characters), `non_ip_source` (the remote host is not an IP literal),
`internal_error` (a parser bug, isolated).

Timestamps: RFC 3339 stamps are used as is. Legacy stamps have no year or zone: they are read in the
source's `timestamp_timezone`; the year is inferred from a reference (now for live lines, the file's
modification time for existing content) so a December line read in January belongs to the previous year;
a line more than five minutes but less than 30 days ahead is `timestamp_in_future`, older than 366 days
is `year_unresolvable`. In the ambiguous DST hour the earlier instant is used and the event gets
`metadata.timestamp_ambiguous`. All events carry UTC.

Hardening against forged logs: sshd patterns are anchored on the right, so the **rightmost**
`from <ip> port <n>` (the one sshd wrote) is the source even if a username embeds
`... from 203.0.113.9 port 1 ssh2`; such records get `metadata.suspicious_syntax = true`. The same flag marks
sudo lines whose working directory or command imitates `; USER=` / `; COMMAND=`. All regexes are ASCII-only.

## 7. Normalized event structure (auth)

Each line that produces an event becomes one object in `{"events": [...]}`. The shape is the backend's
existing `EventIn`; no schema change was needed. Field rules (`mapping.py`):

- `category`: `authentication` for records with a genuine remote IP (sshd; PAM failure whose `rhost` is an
  IP), so the existing `auth.*` rules apply. `process` for local records (sudo, su, PAM without a remote
  host); authentication rules never read `process`.
- `source_ip`: the remote address, or for local events the configured `host_ip` (and
  `metadata.source_ip_is_host = true`). With no `host_ip` a local event is **dropped**, never given an
  invented address. `destination_ip` = `host_ip` for remote events when configured.
- `source_app`: `sshd`, `sudo`, `su` or `pam`. `description` is bounded to 1000 characters.
- `metadata`: flat, fixed keys, absent values omitted: `host` (the log's hostname), `program`, and when
  present `username`, `pid`, `port`, `auth_method`, `target_user`, `tty`, `command`, `failure_reason`,
  `attempts`, `pam_service`, plus flags `invalid_user`, `suspicious_syntax`, `timestamp_ambiguous`,
  `source_ip_is_host` (only when true). `username` is the key the detection rules read.
- `fingerprint`: `lc1:<host_id>:<generation_id>:<byte offset of the line start>` (section 10).
- `raw`: only with `include_raw`, redacted (section 9).

The examples below are **synthetic**: lines written for this page and mapped by running the real
parser and mapper (`host_id` `0123...cdef`, `host_ip` `203.0.113.10`, documentation addresses).

Failed SSH password for an invalid user (remote, `authentication`):

```json
{
  "timestamp": "2026-12-11T09:15:01.123456+00:00",
  "category": "authentication",
  "action": "ssh_login",
  "outcome": "failure",
  "severity": "low",
  "description": "SSH login failed for invalid user admin from 198.51.100.23 (password)",
  "source_ip": "198.51.100.23",
  "source_app": "sshd",
  "metadata": {
    "host": "web01", "program": "sshd", "username": "admin",
    "pid": 1234, "port": 51514, "auth_method": "password", "invalid_user": true
  },
  "fingerprint": "lc1:0123456789abcdef0123456789abcdef:fedcba9876543210fedcba9876543210:100",
  "destination_ip": "203.0.113.10"
}
```
from the line
`2026-12-11T10:15:01.123456+01:00 web01 sshd[1234]: Failed password for invalid user admin from 198.51.100.23 port 51514 ssh2`.

sudo command (local, `process`, no `destination_ip`):

```json
{
  "timestamp": "2026-12-11T09:16:00+00:00",
  "category": "process",
  "action": "sudo_command",
  "outcome": "success",
  "severity": "info",
  "description": "sudo: alice ran /usr/bin/apt as root",
  "source_ip": "203.0.113.10",
  "source_app": "sudo",
  "metadata": {
    "host": "web01", "program": "sudo", "username": "alice", "target_user": "root",
    "tty": "pts/0", "command": "/usr/bin/apt", "source_ip_is_host": true
  },
  "fingerprint": "lc1:0123456789abcdef0123456789abcdef:fedcba9876543210fedcba9876543210:500"
}
```
from `... sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update`. The
argument `update` was dropped because `sudo_log_args` is off. The same line with `sudo_log_args = true`
and `include_raw = true`, and a command `... COMMAND=/usr/bin/mysql -u app --password=hunter2 -h db`,
yields `"command": "/usr/bin/mysql -u app --password=*** -h db"` and
`"raw": "... PWD=*** ; USER=root ; COMMAND=/usr/bin/mysql -u app --password=*** -h db"`.

sudo failure (`metadata` adds `failure_reason` and `attempts`; for `3 incorrect password attempts` the
event reads `"description": "sudo: bob failed (incorrect password, 3 attempt(s)) running /bin/cat as root"`,
`"severity": "low"`, `"metadata": {..., "failure_reason": "incorrect_password", "attempts": 3, ...}`).

PAM failure with a remote host (`pam_unix(vsftpd:auth)` with `rhost=198.51.100.99`) is
`category: authentication`, `action: pam_auth_failure`, `source_app: pam`,
`metadata.pam_service: "vsftpd"`; the same failure with an empty `rhost` (console `login`) is
`category: process`, `source_ip` = `host_ip`, `metadata.source_ip_is_host: true`.

`su` success to root: `category: process`, `action: su`, `severity: low`,
`"description": "su: alice switched to root"`, `source_app: su`.

An IPv6 client (`Failed password for root from 2001:db8::4 port 2222 ssh2`) maps with the canonical
`"source_ip": "2001:db8::4"`.

## 8. Nginx parsing and event structure

### Access log

The format is fixed per source by `log_format`. `"combined"` and `"common"` are built in. A custom
template must use only whitelisted variables: `$remote_addr`, `$remote_user`, `$time_local` or
`$time_iso8601`, `$request` (or `$request_method` + `$request_uri` [+ `$server_protocol`]), `$status`,
`$body_bytes_sent`, `$bytes_sent`, `$request_length`, `$http_referer`, `$http_user_agent`,
`$request_time`, `$upstream_response_time`, `$host`. Required: `$remote_addr`, a time, `$status` and a
request. Fields that can contain spaces (`$request`, `$time_local`, `$http_referer`, `$http_user_agent`,
`$upstream_response_time`) must be inside `"..."` or `[...]`; two variables must be separated by literal
text; no variable may appear twice. Violations are a **startup configuration error**, not a silent
mis-parse. Any other header variable (`$http_cookie`, `$http_authorization`, `$http_x_real_ip`, ...) is
refused so credentials never enter the pipeline. The one exception is `$http_x_forwarded_for`, accepted
only so Rocky's stock `main` format works: it is matched by position, **ignored** (never the client
address, never in metadata) and blanked to `[ignored]` in `raw`. `escape=none` and `escape=json` logs are
not supported.

`$remote_user` is attacker-controlled and unescaped for spaces and brackets. The scanner therefore parses
left of it left to right and right of it right to left (anchored on the quoted fields), so a Basic-auth
name containing a forged timestamp and request cannot produce a second request; such lines carry
`metadata.suspicious_syntax`.

| Line | Result |
|---|---|
| well-formed, status >= 400 (or `emit = "all"`) | event |
| well-formed, status < 400 under `emit = "errors"` | counted as dropped `below_emit_threshold`, not sent |
| request nginx could not parse (`"\x16\x03\x01"`, `-`) | event with `metadata.malformed_request = true`; no method, path or query copied |
| blank line | ignored |
| does not match the format (`malformed_message`), invalid client address (`non_ip_source`), invalid time (`bad_timestamp`, `timestamp_in_future`), bad status (`bad_status`), over 16 384 characters | counted parse failure |

Event shape (`web_mapping.py`):

- `category: web`, `action: http_request`, `source_app: nginx`. `outcome`/`severity`: 401, 403, 429 and 5xx
  are `failure`/`low`; 499 is `unknown`/`info`; other 4xx are `failure`/`info`; 2xx/3xx `success`/`info`.
  The backend's web rules count only `category == web` and `action == http_request`.
- When `auth_paths` matches the path and the status is in `auth_failure_statuses`, the event is instead
  `category: authentication`, `action: web_login`, `outcome: failure`, `severity: low`, so it feeds the
  `auth.*` rules.
- `source_ip` is always the socket peer (`$remote_addr`); `X-Forwarded-For` is never used. Behind a load
  balancer without the nginx realip module or the PROXY protocol every client appears as the balancer.
  IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is reported as IPv4 with `metadata.ipv4_mapped = true`.
- `metadata` (absent fields omitted): `status_code`, `method`, `method_as_logged` (only if upper-casing
  changed it), `path` (as sent, not decoded, at most 512 characters), `query` (redacted, at most 512),
  `http_version`, `bytes`, `request_length`, `user_agent` (256), `referrer` (256, credentials and secret
  query values removed), `request_time`, `upstream_time`, `username`, `host`, and flags
  `malformed_request`, `path_truncated`, `query_truncated`, `suspicious_syntax`.

```json
{
  "timestamp": "2026-12-11T09:15:01+00:00",
  "category": "web",
  "action": "http_request",
  "outcome": "failure",
  "severity": "info",
  "description": "HTTP 404 GET /wp-login.php",
  "source_ip": "198.51.100.23",
  "source_app": "nginx",
  "metadata": {
    "status_code": 404, "method": "GET", "path": "/wp-login.php",
    "query": "user=a&token=***", "http_version": "1.1", "bytes": 153, "user_agent": "curl/8.5.0"
  },
  "fingerprint": "lc1:0123456789abcdef0123456789abcdef:fedcba9876543210fedcba9876543210:10",
  "destination_ip": "203.0.113.10"
}
```
from `198.51.100.23 - - [11/Dec/2026:10:15:01 +0100] "GET /wp-login.php?user=a&token=abcdef HTTP/1.1" 404 153 "-" "curl/8.5.0"`.
With `auth_paths = ["/login"]`, a `POST /login` answered 401 becomes `category: authentication`,
`action: web_login`, `"description": "Web login failed (HTTP 401) POST /login"`.

### Error log

Format `YYYY/MM/DD hh:mm:ss [level] pid#tid: [*conn ]message[, client: ..., server: ..., request: "...", host: "..."]`.
Local time, read in `timestamp_timezone`. Lines below `error_min_level` are counted as dropped
`below_error_level`. The message is free text and so is the request nginx echoes, so a forged
`, client: ` marker inside it is not trusted: the trailer is accepted only if everything from some marker
on forms the ordered `client, server, request, subrequest, upstream, host, referrer` sequence with a valid IP
first (at most 16 markers tried); otherwise no client is attributed and the line is flagged
`suspicious_syntax`.

Event: `action: nginx_error`, `outcome: unknown`, `source_app: nginx`. `category` is `web` when a client is
attributed, else `system` with `source_ip` = `host_ip` and `metadata.source_ip_is_host = true` (dropped if
no `host_ip`). Severity: `emerg`/`alert` high, `crit` medium, `error`/`warn` low, others info.
`metadata`: `level`, `error_kind`, `message` (credentials redacted, at most 512 characters), and when
present `pid`, `connection_id`, `server`, `method`, `path`, `query`, `http_version`, `host`, `referrer`,
`username` (Basic-auth error kinds only), and flags. `error_kind` is one of `file_not_found`,
`access_forbidden`, `rate_limited`, `upstream_timeout`, `upstream_error`, `auth_user_unknown`,
`auth_password_mismatch`, `body_too_large`, `tls_handshake_failed`, `other`.

```json
{
  "timestamp": "2026-12-11T09:15:01+00:00",
  "category": "web",
  "action": "nginx_error",
  "outcome": "unknown",
  "severity": "low",
  "description": "nginx error: open() \"/usr/share/nginx/html/x.php\" failed (2: No such file or directory)",
  "source_ip": "198.51.100.23",
  "source_app": "nginx",
  "metadata": {
    "level": "error", "error_kind": "file_not_found",
    "message": "open() \"/usr/share/nginx/html/x.php\" failed (2: No such file or directory)",
    "pid": 12, "connection_id": 7, "server": "example.org",
    "method": "GET", "path": "/x.php", "http_version": "1.1", "host": "example.org"
  },
  "fingerprint": "lc1:0123456789abcdef0123456789abcdef:fedcba9876543210fedcba9876543210:50",
  "destination_ip": "203.0.113.10"
}
```

A client-less `[emerg] ... bind() to 0.0.0.0:80 failed (98: Address already in use)` maps to
`category: system`, `severity: high`, `source_ip` = `host_ip`, `metadata.source_ip_is_host: true`.

nginx truncates error-log lines at 2048 bytes, so for a very long request the trailer is lost, no client is
attributed and the event is a client-less `system` event; the access log still carries the request.

## 9. Redaction rules

Redaction is a best-effort safety net applied on the host before anything is sent. Free-form command
lines and URLs cannot be guaranteed clean; the defaults send the least.

**Auth (`redact.py`):**

- By default only the executable of a sudo command is sent; the working directory is never sent.
- `sudo_log_args = true`: arguments are kept after redaction of `--password=x` / `--password x` style
  flags (names containing pass, pwd, token, secret, api key, auth, credential, private key,
  client secret), `NAME=value` environment assignments with such names, `-pSECRET` (mysql style),
  `scheme://user:password@host`, `Bearer`/`Basic` tokens, and long opaque strings (32+ characters of
  `A-Za-z0-9+_-`) all replaced by `***`; the result is cut at 512 characters.
- `include_raw = true`: the original line is sent after redaction. For sudo lines `PWD=` is masked and
  arguments are removed (or redacted when `sudo_log_args`); every line then gets the generic redaction and
  an 8192-character cap. Off by default.
- Usernames are sent as logged (account-based rules need them), cleaned of non-printable characters and
  cut at 64 characters. A mistyped password typed as a username would therefore be sent; see
  [security.md](security.md).

**Nginx (`parsers/webtarget.py`):**

- Query values are replaced by `***` when the **parameter name** looks secret (pass, pwd, token, secret,
  key, api key, auth, cred, session, sid, jwt, signature, otp, cookie, csrf, ..., after up to two rounds
  of percent-decoding) or the value is long, varied and credential-like (JWTs; 32+ character opaque
  strings with at least 8 distinct characters; repeated-character padding is kept as attack evidence).
  Parameter names and ordinary values are kept (they are the evidence).
- `user:pass@` is dropped from absolute-form targets and referrers; referrer query secrets are redacted;
  error messages and `raw` get URL userinfo, secret query pairs and Bearer/Basic tokens removed.
- Nothing is decoded or "cleaned": `/a/../b` and `%2e%2e` are sent as logged. Control characters become `?`.
- Not covered: a secret that is a **path segment** (such as a password-reset token in `/reset/<token>`)
  cannot be recognized and is sent. Request bodies and cookies are not in the supported formats.
- `include_query = false` drops the query string from events entirely.

**Never in logs or status:** the API key, usernames, addresses, paths, raw lines. Exceptions are logged by
type and code location only. The status file holds codes and counts only.

## 10. Delivery to SOC-Lite

- **Endpoint and headers:** `POST <server.url>/api/v1/ingest/events`, body `{"events":[...]}` as compact,
  ASCII-only JSON, headers `X-API-Key`, `Content-Type: application/json`, `Accept: application/json`,
  `User-Agent: soc-collector/<version>`. See [api-reference.md](api-reference.md) for the endpoint.
- **TLS:** the platform trust store, certificate and host-name verification always on; no setting weakens
  them. For a private CA set `SSL_CERT_FILE` for the process. Redirects are never followed (they would
  forward the key). Plain `http` only to loopback or with `allow_insecure_http`.
- **Batching:** a poll's events are sent immediately in chunks of at most `batch_size`. A body over
  900 000 bytes, or a `413`, halves the batch and retries at once; a single event too large halts
  (raise `SOC_INGEST_MAX_BODY_BYTES` on the server or disable `include_raw`). While events are
  unconfirmed **no source is polled again** (backpressure).
- **Idempotency:** every event has the fingerprint `lc1:<host_id>:<generation_id>:<offset>`
  (`[A-Za-z0-9:]` only, within the backend pattern). It is stable across restarts and retries for the
  same physical line, unique across file generations, and different for repeated identical text (hashing
  the content would drop legitimate repeated failed logins). The backend de-duplicates on
  **(API key id, fingerprint)** with a unique partial index, so redelivery is harmless but rotating the
  API key resets de-duplication.
- **Confirmation is strict.** Only a `201` whose JSON counts (`accepted + duplicates + rejected +
  failed`) add up to the batch, with no rejected or failed, confirms it. A `207` never confirms.
- **Outcome handling** (`sender.py`, `pipeline.py`):

| Response | Class | Behaviour |
|---|---|---|
| connection refused/reset/closed, DNS failure, timeout, `408` | transient | retry the same events with backoff |
| `429` | transient | retry; wait at least the server's `Retry-After` (integer seconds or HTTP date, capped at `max_retry_after_seconds`) |
| any `5xx` (including `503` "nothing stored") | transient | retry |
| `207` with `failed > 0` and `rejected = 0` (valid events not stored) | transient | resend the **whole** batch; already stored events return as duplicates |
| `207` with `rejected > 0`, or `422` | permanent | **halt**: invalid events are never skipped |
| `401`, `403` | permanent | **halt immediately** (failed key use is audited server-side) |
| other `4xx`, `3xx` | permanent | halt |
| malformed 2xx, counts not adding up, unexpected `200/202/204`, TLS failure | uncertain | retry, **halt after `max_attempts`** consecutive failures |

- **Backoff:** `delay = ceiling x (1 - jitter .. 1)` with `ceiling = min(max_delay, base x 2^(n-1))`; defaults
  give about 0.5-1 s, 1-2 s, 2-4 s, 4-8 s, 8-16 s, 16-32 s, then 30-60 s. Transient failures retry
  **indefinitely** at the capped delay; after `max_attempts` consecutive failures the state is `stalled`
  (loud log, status file) and nothing is dropped. The first success returns to `running`.
- **No dead-letter queue and no disk spool.** Unconfirmed events live only in memory, and the log file is
  the durable buffer: the checkpoint did not move, so after a crash or restart the same lines are re-read
  and re-sent with the same fingerprints. This is also why events are lost if the log itself is rotated
  away and deleted before the collector reads it (section 5).
- **Rate limit:** the backend accepts 600 events per API key per minute by default
  (`SOC_INGEST_RATE_LIMIT_PER_MINUTE`). A backlog above that is delayed by `429` + `Retry-After`, not
  dropped. In the Day 12 lab 700 events were delivered in 10 batches with one 60 s wait, none lost or
  duplicated. `web.emit = "all"` or `from_start` on a large log will hit it.

## 11. Failure behaviour

| Situation | What the collector does |
|---|---|
| **SOC-Lite down, unreachable, 5xx, 429** | Retries forever with capped backoff; status `backing_off` then `stalled`; `status` exits 1. The checkpoint does not move; nothing is lost while the source log still exists. Memory is bounded (one poll is held; reading stops). Delivers exactly once on recovery (Day 12/13 labs: backend paused or stopped, MongoDB cut, network cut, 429) |
| **Bad, revoked or wrong-scope key, disabled source (401/403)** | Halts at once, exit **5**, `halt_reason: auth_rejected`. A disabled source looks exactly like a bad key to the caller. Fix the key/source, restart; the events are resent |
| **Source `allowed_apps` lacks a sent app (422/207, field `source_app`)** | Halts, exit 5, `events_rejected` with `rejected_fields: ["source_app"]`; the log names the apps to register. Nothing is skipped |
| **TLS failure** (untrusted CA, wrong name, expired, TLS to a plain port) | Retried like a transient failure, then halts after `max_attempts` failures (roughly 15 to 30 seconds with defaults), exit 5, `halt_reason: tls`. Never retried over HTTP |
| **Malformed or irrelevant log lines** | Counted (`parse_failures`, `lines_ignored`, `lines_suppressed`, `events_dropped`) and committed with their batch; never sent, never stop the collector. Log content never appears in counters or logs |
| **Unexpected exception mapping a line** | Halts (`mapper_error`, exit 5). Lines before it are delivered and committed; that line and everything after stay uncommitted; restart after upgrading resumes at that line |
| **Log file unreadable (permission), missing, symlink, not a regular file, I/O error** | Source reported in `source_problems`; status degraded (exit 1); other sources keep working; resumes without loss when access returns. At startup: exit 3 only if **no** source is usable and at least one exists but is unusable. All sources missing is allowed (they are monitored until they appear) |
| **Checkpoint write fails (disk full, read-only)** | The server already has the events; the commit is retried with backoff (`checkpoint_commit_errors`); polling stays paused. A crash meanwhile only causes a harmless resend. Writing `delivery_status.json` failing is logged and never affects delivery. If the disk is full **at startup** (host id or lock) the start fails with exit 3 |
| **State directory unsafe or checkpoint from a newer version** | Exit 3, nothing touched |
| **Second instance on the same `state_dir`** | Exit 4 |
| **SIGINT / SIGTERM / SIGHUP** | Graceful: stops before the next poll or batch, lets an in-flight request finish (at most `timeout_seconds`), commits it if confirmed, abandons unconfirmed events in memory (never committed). Exit 0. A **second** signal exits at once (130, 143, 129); safe for the same reason |
| **SIGKILL / crash / power loss** | The `flock` is released by the kernel, so no stale lock. Restart resends from the last checkpoint |
| **Unexpected failure** | Exit 70; cleanup still runs |

Exit codes of `run`: `0` clean stop, `2` invalid configuration or credentials, `3` startup failure, `4`
another instance running, `5` **permanent delivery halt** (do not restart automatically), `70` unexpected
failure.

## 12. Running, health, status and metrics

Install from the repository (no package is published):

```bash
cd collector
uv sync
```

The entry point is `soc-collector` (also `python -m soc_collector`). Output of `--help` (verified):

```text
usage: soc-collector [-h] [--version] {check-config,run,status} ...

  check-config  validate the configuration and credentials
  run           run the collector until stopped (SIGINT/SIGTERM/SIGHUP)
  status        show the collector's last reported status (read-only)

soc-collector check-config --config CONFIG [--check-sources]
soc-collector run          --config CONFIG [--log-level {debug,info,warning,error}]
soc-collector status       (--config CONFIG | --state-dir STATE_DIR)
```

```bash
export SOC_COLLECTOR_API_KEY_FILE=/path/to/key          # mode 0600, owned by the collector user
soc-collector check-config --config config.toml --check-sources
soc-collector run --config config.toml                  # until stopped; logs to stderr
soc-collector status --config config.toml               # read-only; safe while it runs
```

- `check-config` is offline. It validates the file and key, prints a summary (never the key) including the
  `source_app` values that will be sent, and with `--check-sources` also checks each log (`source ok`,
  `source missing`, `source PROBLEM: denied|symlink|not_regular|io`) and the state directory, read-only and
  without taking the lock. Exit 0, 2 (config) or 3 (sources/state).
- `run` logs in one fixed format to stderr (default level `info`; under systemd it goes to the journal).
  It sets `umask 077`. There are **no** commands to reset, skip, replay or force-unlock: each would bypass
  checkpoint safety or discard events.
- `status` reads `state_dir/delivery_status.json` without following symlinks, size-capped, and prints only
  whitelisted, validated fields; the operator instructions come from the program, not from the file. It
  needs no credentials.
- **No metrics endpoint and no port.** Nothing listens. Metrics are in-process counters written to the
  status file.

`status` exit codes: `0` OK or cleanly stopped, `1` degraded (running with a delivery or source problem),
`3` no usable status file, `5` halted, `6` unclean (the process is gone, or silent for more than 60 s,
without having stopped cleanly). Example after the server became unreachable (from a real run against a
loopback stand-in):

```text
DEGRADED: running, but delivery or a source has a problem
  lifecycle:      running (pid 75993), status updated 3s ago
  delivery state: backing_off
  version:        0.1.0
  this process:   events_sent=2 events_duplicate=0 events_rejected=0 batches_accepted=1 pending_events=1 sources_with_problems=0 (counters reset on restart)
```

and after a `401`:

```text
HALTED: delivery is halted and needs an operator
  halt reason:    auth_rejected
  what to do:     The server refused the API key (401/403). Check the key, its ingest:write scope and that the source is active in SOC-Lite, then restart. No events were lost: nothing was acknowledged.
```

**Status file** `state_dir/delivery_status.json` (mode 0600, replaced atomically, rewritten at least every
5 s and immediately on a state change, so counters shown can lag by up to 5 s): `version`, `updated_at`,
`state` (`running`, `backing_off`, `stalled`, `halted`), `halt_reason`, `operator_action`, `last_failure`,
`rejected_fields`, `source_problems` (source path and problem codes), `process` (`pid`, `started_at`,
`version`, `lifecycle` = `starting`, `running`, `stopping`, `stopped`, `halted`, `failed`, `exit_reason`,
`exit_code`), `counters_scope: "this_process_only"`, `counters`, `gauges`.

**Counters** (fixed names; a label comes from a closed vocabulary, unknown folds into `other`):
`lines_read`, `records_parsed` (by record kind), `lines_suppressed` (by reason), `lines_ignored`,
`parse_failures` (by reason), `events_dropped` (by reason: `preauth_close_disabled`,
`unpublishable_no_host_ip`, `below_emit_threshold`, `below_error_level`), `events_queued`, `events_sent`,
`events_duplicate`, `events_rejected`, `batches_attempted`, `batches_accepted`, `retry_attempts`,
`http_responses` (by class `2xx`... or `none`), `delivery_failures` (by kind), `checkpoint_commits`,
`checkpoint_commit_errors`, `source_notices` (by kind), `rotation_gaps`, `source_recoveries`,
`batch_splits`. **Gauges:** `pending_events`, `in_flight_lines`, `polling_paused`,
`consecutive_failures`, `next_attempt_in_seconds`, `effective_batch_limit`, `sources_with_problems`.
Counters restart at zero with the process. The Sources page in the SOC-Lite UI separately shows what the
server received per source (`last_seen_at`, accepted/duplicates/rejected counts); see
[integrations.md](integrations.md).

## 13. Deployment notes

Checklist (from `collector/README.md`, consistent with the code):

1. A dedicated unprivileged **service user**, no login shell. Read access to the log through `adm`
   (Debian/Ubuntu) or an ACL (RHEL family; section 3).
2. `state_dir` on a local filesystem, mode 0700, owned by that user.
3. The API key in a 0600 file owned by that user, passed with `SOC_COLLECTOR_API_KEY_FILE`. Create the key
   in SOC-Lite for a source whose `allowed_apps` lists every value `check-config` prints (`sshd`, `sudo`,
   `su`, `pam`, `nginx`, as applicable).
4. An `https://` URL; for a private CA set `SSL_CERT_FILE`.
5. `host_ip` set to the machine's own address, or local events cannot be published.
6. `check-config --check-sources`, then `run`. Alert on `soc-collector status` exit codes 1, 5, 6 and 3.
7. A supervisor's stop timeout must exceed `server.timeout_seconds` plus a few seconds.

Install (as validated on Day 29 in an Ubuntu 24.04 container; adapt paths and groups to your distribution):

```bash
# build the wheel once on a workstation:  (cd collector && uv build --wheel --out-dir dist)
python3 -m venv /opt/soc-collector
/opt/soc-collector/bin/pip install soc_collector-0.1.0-py3-none-any.whl
ln -s /opt/soc-collector/bin/soc-collector /usr/local/bin/soc-collector
useradd --system --no-create-home --shell /usr/sbin/nologin soc-collector
usermod -aG adm soc-collector            # Debian/Ubuntu log access; RHEL: use an ACL, see setup.md
install -d -m 0700 -o soc-collector -g soc-collector /var/lib/soc-collector
install -d -m 0750 -o root -g soc-collector /etc/soc-collector   # config.toml and api.key (mode 0640)
# write the unit below to /etc/systemd/system/soc-collector.service, then:
systemctl daemon-reload && systemctl enable --now soc-collector
```

Example systemd unit from `collector/README.md`. **Validated on Day 29 in a real systemd (PID 1) inside an Ubuntu 24.04 container**
(`collector/lab/systemd/validate.sh`, 24 checks): the service starts and is enabled, runs as the unprivileged
user, delivers sudo/PAM events and synthetic sshd lines to SOC-Lite, restarts after `SIGKILL`, is **not**
restarted after exit 5, and stops cleanly within the stop timeout. Not covered: a full VM boot, SELinux or Rocky
Linux (the unit was not run there), journald-only hosts without a text auth log, and real sshd traffic (the
sshd lines were written with `logger`).

```ini
[Unit]
Description=SOC-Lite auth log collector
After=network-online.target
Wants=network-online.target

[Service]
User=soc-collector
Group=soc-collector
Environment=SOC_COLLECTOR_API_KEY_FILE=/etc/soc-collector/api.key
ExecStart=/usr/local/bin/soc-collector run --config /etc/soc-collector/config.toml
# Exit 5 is a permanent halt: do not restart it blindly; read `soc-collector status`.
Restart=on-failure
RestartPreventExitStatus=5 2 4
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/soc-collector
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
```

Note: ADR-0014's exit-code table also says not to restart automatically on exit 3 (startup failure), while
this unit's `RestartPreventExitStatus` lists `5 2 4`; consider adding `3`. The Day 13 report recommends
`NoNewPrivileges=yes` under systemd (the lab's `docker exec` did not set it).

There is no Docker image, Compose service, package or installer for the collector. Day 19 ran the real
collector inside the lab containers (`collector/tests/lab/day19.py`; see
[day19-demonstration-guide.md](day19-demonstration-guide.md)), which is a demonstration harness, not a
deployment method.

## 14. Verifying a collector end to end, safely

Use only synthetic data on a throwaway directory and a loopback stand-in server. Nothing here touches a
real SOC-Lite, a real log or the network beyond `127.0.0.1`. (This exact procedure was run while writing this
page.)

1. Create a scratch directory, a 0700 state directory and a fake key file (a placeholder, not a real key):
   ```bash
   D=$(mktemp -d) && mkdir -m 700 "$D/state" && cd "$D"
   (umask 077; printf '%s\n' 'PLACEHOLDER_KEY_0123456789abcdef' > api.key)
   ```
2. Write synthetic log lines with a current timestamp (a future timestamp is rejected):
   ```bash
   TS=$(date -u +%Y-%m-%dT%H:%M:%S+00:00)
   {
     echo "$TS web01 sshd[1234]: Failed password for invalid user admin from 198.51.100.23 port 51514 ssh2"
     echo "$TS web01 sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update"
   } > auth.log
   ```
3. A configuration pointing at loopback (plain http to loopback is allowed without `allow_insecure_http`).
   `from_start = true` makes the collector read the file you just wrote:
   ```toml
   [server]
   url = "http://127.0.0.1:18080"
   api_key_file = "/path/to/scratch/api.key"
   [collector]
   state_dir = "/path/to/scratch/state"
   host_ip = "203.0.113.10"
   [options]
   from_start = true
   flush_interval_seconds = 0.5
   [[sources]]
   path = "/path/to/scratch/auth.log"
   timestamp_timezone = "UTC"
   ```
4. A stand-in ingest server that accepts everything and prints what it receives (`stub.py`):
   ```python
   import json
   from http.server import BaseHTTPRequestHandler, HTTPServer

   class H(BaseHTTPRequestHandler):
       def do_POST(self):
           events = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["events"]
           print(self.path, "key-header:", "X-API-Key" in self.headers, "events:", len(events), flush=True)
           for e in events:
               print("  ", e["category"], e["action"], e["outcome"], e["source_app"], e["source_ip"], flush=True)
           out = json.dumps({"accepted": len(events), "duplicates": 0, "rejected": 0,
                             "failed": 0, "errors": []}).encode()
           self.send_response(201); self.send_header("Content-Length", str(len(out)))
           self.end_headers(); self.wfile.write(out)
       def log_message(self, *a): pass

   HTTPServer(("127.0.0.1", 18080), H).serve_forever()
   ```
   Run it with `python3 stub.py` in one terminal.
5. In the collector directory: `soc-collector check-config --config config.toml --check-sources`, then
   `soc-collector run --config config.toml`. The stand-in prints
   `/api/v1/ingest/events key-header: True events: 2` followed by
   `authentication ssh_login failure sshd 198.51.100.23` and `process sudo_command success sudo 203.0.113.10`.
   `soc-collector status --config config.toml` reports `OK: running`.
6. Exercise failure paths (each was observed): stop the stand-in and append a line, so `status` becomes
   `DEGRADED` with `delivery state: backing_off` and the log shows `delivery not confirmed (network), attempt N`;
   send `SIGTERM` (exit 0, "stopping with 1 unconfirmed event(s)... will be resent"); restart against a
   stand-in that answers `401` and see `delivery HALTED: auth_rejected` and exit **5**; restart against the
   working stand-in and the pending event is delivered once. `chmod 644 api.key` gives exit 2;
   `chmod 000 auth.log` with `check-config --check-sources` prints `source PROBLEM: ... denied` and exits 3.
7. Delete the scratch directory. To test against a real SOC-Lite use a **disposable** stack and a
   dedicated source and key, never production credentials, and register `allowed_apps` first.

Repository tests (see `collector/README.md`): `uv run pytest` (unit, no backend needed),
`uv run pytest tests/process` (real signals and exit codes against loopback servers),
`uv run pytest -m lab tests/lab` (opt-in Docker lab, about 14 minutes, removes only `soccollab-*`
resources) and the contract tests against the real backend code.

## 15. Troubleshooting

| Symptom | Verified cause | Fix |
|---|---|---|
| `error: ... API key file ... has unsafe permissions 0644` (exit 2) | key file readable by group/others | `chmod 600`, owned by the service user |
| `...is a symbolic link` / `...not owned by the user running the collector` | key file is a symlink or foreign-owned | use a regular file owned by the service user |
| `Both SOC_COLLECTOR_API_KEY and a key file are set` | inline key plus file setting | configure exactly one |
| `an API key must not be stored in the configuration file` | `api_key` present in the TOML | remove it; use the env var or key file |
| `...timestamp_timezone is required` | `auth` or `nginx_error` source without it | add an IANA zone or `"UTC"` |
| `...timestamp_timezone ... is not a known IANA zone (is the system tz database installed?)` | no `tzdata` | install `tzdata`, or use `"UTC"` if the host logs in UTC |
| `server.url uses plain http to a non-loopback host` | `http://` to a remote host | use `https://` (or `allow_insecure_http` on an isolated network only) |
| `check-config --check-sources` exit 3, `source PROBLEM: denied` (or startup `no usable log source`) | the service user cannot read the log | Debian: add to `adm`. RHEL: ACL on the log; for nginx also the directory (section 3) |
| Rocky nginx collector works, then stops after a rotation | logrotate re-created the log without the ACL | add the default ACL entry (`setfacl -d -m u:...:r /var/log/nginx`) |
| Nothing appears for old log content | first run starts at the end of the file | set `options.from_start = true` before the first run (a checkpoint always wins), or accept new lines only |
| Exit 4, "another collector instance is already running" | the `state_dir` lock is held | stop the other instance; two collectors must not share a state directory |
| Exit 3, "startup failed: The state directory ... is writable by group or others" (or foreign-owned, or a symlink) | unsafe state directory | `chmod 700`, owned by the service user |
| Exit 3, "...checkpoint ... written by a newer collector" | downgrade | run the newer version; the checkpoint is never overwritten |
| Exit 5 / `halt reason: auth_rejected` | 401/403: wrong, revoked or wrong-scope key, or the source is disabled | fix the key (`ingest:write`) or re-enable the source; restart |
| Exit 5 / `events_rejected`, `rejected_fields: source_app` | the source's `allowed_apps` does not list a sent app | add every app printed by `check-config` (`sshd, sudo, su, pam, nginx`) in SOC-Lite; restart |
| Exit 5 / `client_error` or `unexpected_status` or `malformed_response` | wrong URL path, a proxy in between, wrong server | check `server.url` and any proxy; restart |
| Exit 5 / `redirect` | the server redirected; redirects are never followed | set `server.url` to the final address |
| Exit 5 / `tls` | certificate not trusted, wrong name, expired, or TLS to a plain port | fix the certificate or `SSL_CERT_FILE`; verification cannot be disabled |
| Exit 5 / `payload_too_large` | one event bigger than the server body limit | raise `SOC_INGEST_MAX_BODY_BYTES` or set `include_raw = false` |
| Exit 5 / `mapper_error` | an internal bug on one line | keep the log and state directory, report without publishing log content, upgrade, restart (resumes at that line) |
| `status` says `stalled` or `backing_off`, `last_failure: network`/`server_error`/`rate_limited` | SOC-Lite unreachable, erroring or rate limiting | check the server; nothing is lost; it recovers by itself |
| `status` exit 6 / `UNCLEAN` | the process died or the status is older than 60 s | restart under a supervisor; the log is the durable buffer |
| `status` exit 3, "unavailable: missing" | no status file yet, or wrong `state_dir` | start the collector or fix `--state-dir` |
| Local events (sudo, su, local PAM) never reach SOC-Lite | no `host_ip`; counter `events_dropped{unpublishable_no_host_ip}` | set `collector.host_ip` to the host's real, non-loopback address |
| No sshd events although logins happen | journald-only host (no `auth.log`), wrong path, or timestamps rejected (`parse_failures`: `bad_timestamp`, `timestamp_in_future`, `year_unresolvable`) | check the path/kind; check the host clock and `timestamp_timezone` |
| Many `parse_failures{malformed_message}` on an nginx access log | `log_format` does not match the file | set `log_format` to the exact nginx template (Rocky's stock `main` needs the template in section 8) |
| Nginx 200 responses never appear | `web.emit = "errors"` is the default | intentional; `emit = "all"` exceeds the 600/min ingest limit on a busy site |
| `rotation_gap` notice | the checkpointed generation was compressed or deleted before it was read | data in it is gone; keep downtime below one rotation period |
| Nginx error events show `source_ip` = the host, category `system` | no client in the line (a local condition, or a truncated long line) | expected; needs `host_ip` |

## 16. Limitations

Stated plainly, from the code and the Day 12, 13 and 19 reports.

**Coverage**
- Files only. No journald, no syslog listener, no other log producers or formats (section 1).
- `su` on the RHEL family produces no event (util-linux logs PAM lines only; the PAM line is suppressed as
  su's duplicate). Pinned by a lab test.
- An **aborted sudo prompt** (interrupted after one wrong password) is in the log but produces no event:
  only a `pam_unix(sudo:auth)` line is written, which is suppressed while waiting for a summary line that
  never comes. Closing it needs a timed hold of suppressed lines; recommended as a follow-up, not done.
- Only `pam_unix` authentication failures are parsed; `pam_sss`, `pam_faillock`, session lines and
  `Received disconnect` are ignored. Linux-PAM `rhost` hostnames (not IPs) are `non_ip_source` failures.
- OpenSSH 9.8+ per-source penalties make sshd drop connections itself; the collector reports only what
  sshd logged.
- Nginx: successful (2xx/3xx) requests are not emitted by default, so a probe that succeeds is invisible
  to the web rules; `emit = "all"` exceeds the ingest rate limit on a busy site. A client's address behind
  a reverse proxy is the proxy unless realip or the PROXY protocol is configured; `X-Forwarded-For` is never
  used. JSON logs, HTTP/3 specifics and unsafe formats are unsupported. A secret in a URL **path** cannot be
  redacted. nginx truncates error-log lines at 2048 bytes. The error log depends on a correct
  `timestamp_timezone`. Lines over 16 KiB (nginx) or 8192 characters (auth) are counted failures.
- Detection quality is a property of the backend rules, not the collector. At its provisional defaults
  `web.not_found_scan` flagged a broken-asset page and a stale-sitemap crawler (benign, synthetic) and
  missed a 9-path scan and a slow scan; distributed probing is not correlated across sources. See
  [day13-nginx-lab.md](day13-nginx-lab.md) and [detection-rules.md](detection-rules.md).

**Delivery and state**
- At-least-once delivery, effectively-once storage; not exactly-once. De-duplication is per API key.
- No disk spool or dead-letter queue; the log file is the buffer. Rotated files that are compressed or
  deleted before being read are lost (`rotation_gap`), and so are `copytruncate` lines between copy and
  truncate. Intermediate readable rotated files are also skipped after such a gap.
- A halted collector exits (code 5) and stays halted until an operator fixes the cause; events that can
  never be accepted (for example a version mismatch) cannot be skipped by design.
- One thread and one poll at a time; throughput is bounded by the ingest rate limit (600 events/min per
  key by default), not by the collector.
- Counters are per process and reset on restart. No metrics endpoint. No configuration reload. Shutdown
  can take up to `server.timeout_seconds`.
- A lost `state_dir` mints a new `host_id`; a following `from_start` run re-ingests.

**Evidence and operations**
- Lab evidence covers Ubuntu 24.04, Rocky 9 and Rocky 8 only, in containers. IPv4-mapped IPv6 handling,
  link-local/zone-id addresses, `Failed publickey`, RHEL-style `login` PAM with `rhost`, `sudo` with `TSID`
  and hostile or oversized lines are covered by **synthetic** unit fixtures (`tests/unit/test_parsers_synthetic.py`),
  not real captures. (OpenSSH 9.8+ `sshd-session` is real: the Rocky 9 lab test asserts it.) Real sshd was observed
  never to write IPv4-mapped addresses.
- The systemd unit is untested; there is no packaging. Behaviour under systemd, SELinux enforcement on
  hardened hosts and kernel inotify limits were not exercised (the collector polls and does not use inotify).
- One lab observation is unexplained: a Rocky `sudo_command` event was missing from the tally once in one
  full run and did not recur (Day 12 report).
- The capability lists in the lab reports describe the lab's service containers, not the collector.
