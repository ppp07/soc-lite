# 0015. Nginx access and error log collection

- Status: Accepted, implemented in Day 13 (merged in #40; approved by the owner on 2026-12-06 with three clarifications, below)
- Date: 2026-12-06

## Context

Day 12 delivered a Linux authentication collector (ADR-0014): a separate, standard-library-only
package that tails log files, parses them, maps records to the existing `EventIn` contract and
delivers them at-least-once with crash-safe checkpoints, verified TLS and backend deduplication.
Day 13 adds Nginx access and error logs on the same framework.

What the code already gives us, and what it does not:

- The tailer (rotation, checkpoints, symlink and permission refusal), the sender (TLS, retries,
  `Retry-After`, 413/429), the fingerprint scheme (`lc1:<host_id>:<generation_id>:<offset>`,
  independent of the log format), the pipeline loop, metrics, status file, runner and CLI know
  nothing about authentication logs and are reused unchanged.
- The parser result types (`AuthRecord`, `RecordKind`, `LineParser`), the mapper
  (`EventMapper`) and the source configuration (`[[sources]]` has no `kind`) are
  authentication-specific and must be generalized.
- Backend: `access.repeated_denied` already fires on `metadata.status_code` 401/403, but only for
  non-authentication events whose outcome is not `success`. `events.high_volume` counts every
  event at or above `min_event_severity` (default `info`). `NormalizedEvent` exposes the HTTP
  status but **not** the request path, method or user agent, so path-based detection is not
  possible today.
- The backend accepts at most **600 events per API key per minute** (`SOC_INGEST_RATE_LIMIT_PER_MINUTE`)
  in batches of at most 500.

Goal: a maintainable, secure Nginx integration that genuinely extends SOC-Lite, with detections
that are justified, not just another parser.

## Clarifications from the approval

1. `error_min_level` stays `warn`.
2. `auth_failure_statuses` stays `[401, 403]`, but a 403 is **access-denied by default**: a 403
   (or 401) outside a configured `auth_paths` entry is an ordinary web event and feeds
   `access.repeated_denied`, never the authentication rules. Only requests on configured
   `auth_paths` whose status is in `auth_failure_statuses` become `category=authentication`.
3. The distinction between **parsed**, **malformed** and **intentionally ignored** records is part
   of the contract and is preserved end to end:
   - *Parsed*: a well-formed log line. This includes a well-formed line whose **request** nginx
     could not parse as HTTP (garbage bytes, an empty or `-` request): it is a parsed record
     flagged `malformed_request`, with no method or path copied from the garbage, and it is a
     security-relevant event (status 400 and friends), not a failure.
   - *Malformed*: the **log line itself** does not match the format, or a mandatory field is
     invalid (time, status, client address). It is a counted failure with a reason code and never
     any log content. It is never silently dropped and never attributed to an invented address.
   - *Intentionally ignored*: well-formed but deliberately not handled (blank lines). Policy
     decisions such as "below `error_min_level`" or "below the emit threshold" are **not** the
     parser's: the parser reports the record and the mapper drops it under a named, counted reason.

## Decision

Seven decisions, approved before this ADR was written.

### 1. Backend scope: three `web.*` rules, detection stays in the backend

The collector normalizes; it does not detect. Signature knowledge lives in one place, the backend.

- Extend `NormalizedEvent` with `http_method`, `http_path` and `user_agent`, read from
  `metadata.method`, `metadata.path`, `metadata.user_agent` with the same defensive re-checking as
  `username` and `http_status`. No schema change: the event contract is unchanged.
- **`web.suspicious_requests`** (enabled by default). Per source IP, requests matching signature
  families: path traversal (`../`, `%2e%2e`, double-encoded forms), sensitive files (`/.env`,
  `/.git/`, `/etc/passwd`, `wp-config`, cloud credential paths, `/proc/self/`), well-known probe
  paths, and scanner user agents (sqlmap, nikto, masscan, zgrab, gobuster, dirbuster, wpscan,
  nuclei, ffuf and similar). ATT&CK T1190 (and T1595.002/.003 for scanner agents).
- **`web.not_found_scan`** (enabled by default). Per source IP, at least N responses with status
  404 **and** at least M distinct paths in the window. The distinct-path condition is the
  justification: one broken asset retried in a loop is not a scan. ATT&CK T1595.003.
- **`web.server_errors`** (**ships disabled**, like ADR-0013's rules). Per source IP, at least N
  5xx responses in the window. A 5xx burst is as often an outage as an attack, so it is opt-in.
- All three count only events with `action == http_request`, so the error log can never double
  count a request that already produced an access-log event.
- Thresholds are **provisional**. They will be tuned against lab traffic and the existing
  synthetic benign baseline (`app/modules/detection/benchmark.py`), reported as simulated, and
  recorded in the PR. Every rule gets a MITRE mapping in `mitre.py` and `docs/mitre-attack.md`.
- Reused, not duplicated: `access.repeated_denied` (401/403 bursts), `events.high_volume`
  (documented for `emit = "all"`), and the authentication rules via decision 5.
- Not built: a request-rate anomaly rule (needs every request, see decision 2) and any ML.

### 2. Which requests become events: errors by default, everything opt-in

Default `emit = "errors"`: access lines with status >= 400, and requests nginx could not parse as
HTTP (status 400 with no usable request line). `emit = "all"` is opt-in.

Lines that are not emitted are **never silently lost**: they are counted
(`events_dropped{reason="below_emit_threshold"}`), so `lines_read` still reconciles exactly to
events + dropped + suppressed + ignored + failures. Nothing that was turned into an event is
ever discarded, and a checkpoint advances only past server-confirmed events, as in Day 12.

**Consequence, stated plainly:** with the default, a request that succeeds (HTTP 200/3xx) never
reaches SOC-Lite. A path-traversal probe that nginx answers with 200 is invisible unless the
operator sets `emit = "all"`. Option (C) (a shared "tripwire" list in the collector) was rejected
because it would duplicate the backend's signature knowledge.

### 3. Log formats

`combined` (default), `common`, and custom `log_format` templates compiled from a **whitelist** of
variables. JSON logs are deferred.

- Whitelist: `$remote_addr`, `$remote_user`, `$time_local`, `$time_iso8601`, `$request`,
  `$request_method`, `$request_uri`, `$server_protocol`, `$status`, `$body_bytes_sent`,
  `$bytes_sent`, `$request_length`, `$http_referer`, `$http_user_agent`, `$request_time`,
  `$upstream_response_time`, `$host`.
- The template is compiled once at startup into an anchored, length-bounded pattern, one grammar
  per variable (for example `$status` is exactly three digits). An unknown variable, an ambiguous
  template (two variables with no literal between them) or a template missing the minimum
  (`$remote_addr`, a time variable, `$status`, and `$request` or method plus URI) is a
  **configuration error at startup**, never a silent mis-parse.
- Header variables such as `$http_cookie` and `$http_authorization` are deliberately not in the
  whitelist, so credentials never enter the pipeline even if present in the operator's format. The one
  exception, added in Stage 5, is `$http_x_forwarded_for`, accepted **only as an ignored field** so that
  Rocky's stock format works: it is matched for position, never readable by a parser, never used for the
  address and blanked in `raw`.

### 4. Client IP: `$remote_addr` only

The source address is `$remote_addr` exactly as nginx logged it. `X-Forwarded-For` is
attacker-controlled and is never trusted. Operators behind a proxy or load balancer should use
nginx's realip module (which rewrites `$remote_addr`) or the PROXY protocol.
A non-IP `$remote_addr` (for example `unix:`) is a counted parse failure (`non_ip_source`),
never an invented address.

**Warning for the documentation:** behind a load balancer without realip, every event carries the
balancer's address, and the IP-grouped rules would aggregate all clients into one entity.

### 5. Login paths: opt-in mapping onto the existing authentication rules

`auth_paths = ["/login", "/wp-login.php", "/api/auth/*"]` (exact path, or prefix with a trailing
`*`) and `auth_failure_statuses` (default `[401, 403]`). An access event whose normalized path
matches and whose status is in that list is emitted as `category=authentication`,
`action=web_login`, `outcome=failure`, `severity=low`, with `metadata.username` taken from
`$remote_user` when present. The existing `auth.*` rules then apply unchanged.

Limits: only **failures** are mapped. Success cannot be inferred from a status code (many
applications answer a failed login with 200 and an error page), so
`login.success_after_failures` cannot use this. 403 can be an authorization or WAF block rather
than a bad password, which is why the statuses are configurable.

### 6. Line limit: 16 KiB for web sources

Nginx accepts request lines up to 8 KiB, so a legitimate access line can exceed Day 12's 8,192
character parse cap, and long URIs are exactly what scanners send. Web parsers accept 16 KiB
(`MAX_WEB_LINE_CHARS`); the tailer's own 64 KiB cut is unchanged and longer lines remain a counted
`line_too_long` failure. Field bounds after parsing: `path` 512, `query` 512, `user_agent` 256,
`referrer` 256, `description` 1000 (the backend's limit), `raw` 8192 (the backend's limit). A
truncated field is flagged (`path_truncated`, `query_truncated`), never silently cut.

### 7. Lab

The Day 12 lab framework is extended, not copied. New label value `collector-day13`
(`LABEL_VALUE` becomes a parameter); every identification, snapshot and cleanup rule applies to
the new label exactly as in Day 12. Targets: Nginx from the **Ubuntu 24.04 package** and from the
**Rocky Linux 9 package**, with the installed versions recorded in the report. The official
`nginx` Docker image is not used: it links its logs to `/dev/stdout`, which the collector refuses
by design (symlinks and non-regular files); the lab configures real log files. No privileged
containers, `cap_drop ALL`, capabilities derived by experiment, collector as a non-root user.

## Architecture

### Components

| Module | Change |
|---|---|
| `parsers/web_access.py` (new) | `combined`, `common` and template parsing; one line in, one result out, never raises |
| `parsers/web_error.py` (new) | `YYYY/MM/DD HH:MM:SS [level] pid#tid: *cid message, client: ..., request: ...` |
| `parsers/webtarget.py` (new) | request-target parsing, normalization and redaction shared by both parsers |
| `parsers/base.py` | a `Parser` protocol; `WebAccessRecord`, `WebErrorRecord`; `RecordKind` gains web kinds |
| `config.py` | `[[sources]] kind = "auth" \| "nginx_access" \| "nginx_error"` (default `auth`, so existing configs are unchanged), `log_format`, web options |
| `mapping.py` / `web_mapping.py` (new) | `EventMapper.map` dispatches on record type; `SOURCE_APPS` gains `nginx` |
| `pipeline.py` | `Source.parser` typed as the protocol; metrics label from the record kind |
| backend `normalization.py`, `rules/web.py` | decision 1 |

Unchanged: tailer, state, sender, retry, secrets, status, health, runner lifecycle, fingerprints.

### Timestamps

- Access log: `$time_local` (`05/Dec/2026:13:55:36 +0000`) carries its own offset, parsed with a
  fixed English month table (nginx does not localize it), so no `timestamp_timezone` is needed.
  `$time_iso8601` likewise.
- Error log: local server time with no zone. `timestamp_timezone` is **required** for
  `nginx_error` sources; conversion reuses Day 12's DST handling (an ambiguous time takes the
  earlier instant and is flagged `timestamp_ambiguous`; a nonexistent time is a counted failure).
  The year is in the line, so no year inference is needed.
- The existing future-timestamp and range checks apply.

### Event mapping

Access log (`category=web`, `source_app=nginx`, `action=http_request`):

| Status | outcome | severity |
|---|---|---|
| 2xx, 3xx (only with `emit = "all"`) | `success` | `info` |
| 401, 403, 429 | `failure` | `low` |
| 400 (including unparseable requests), 404 and other 4xx | `failure` | `info` |
| 499 | `unknown` | `info` |
| 5xx | `failure` | `low` |
| outside 100-599 | counted failure `bad_status`, no event | |

Metadata (flat, bounded, fixed keys; absent fields are omitted, never invented): `status_code`
(int, the convention the rules read), `method`, `path`, `query` (redacted; present only if
`include_query`), `http_version`, `bytes`, `user_agent`, `referrer` (redacted), `request_time`,
`username` (from `$remote_user`, `-` means none), `host` when `$host` is in the format, and flags
`malformed_request`, `path_truncated`, `query_truncated`.

Error log (`action=nginx_error`): level to severity (`emerg`/`alert` high, `crit` medium,
`error`/`warn` low, below that info); `error_min_level` defaults to `warn`. A line with `client:`
is `category=web` with that IP as `source_ip`; a line without one is `category=system` and, as in
Day 12, uses the configured `host_ip` (flagged `source_ip_is_host`) or is dropped and counted
(`unpublishable_no_host_ip`). A small set of well-known messages is classified into
`metadata.error_kind` (file not found, access forbidden by rule, request/connection limiting,
upstream timeout, basic-auth user not found or password mismatch, oversized body, TLS handshake
failure); everything else is `other`. The message text is redacted and bounded like any other
field.

### Fingerprints and deduplication

Unchanged: `lc1:<host_id>:<generation_id>:<offset>`, unique per physical line, stable across
restarts, different for repeated identical text, within the backend's pattern. One line makes at
most one event.

## Security considerations

- **Everything in a web log is attacker-controlled** (path, query, user agent, referrer, the
  basic-auth username, the error message). All of it is parsed by anchored, length-bounded
  patterns, stripped of control characters, bounded, and never copied into the collector's own
  logs or counters (failures are reason codes only, as in Day 12).
- **Log forging:** nginx escapes quotes, backslashes and control bytes as `\xNN`. Parsers
  tolerate and keep that escaping and never assemble output from unescaped text. Content that
  imitates log structure is flagged, not trusted.
- **Redaction before anything leaves the host:** query values for secret-like parameter names
  (`token`, `password`, `secret`, `key`, `auth`, `session`, `jwt`, `signature` and similar) and
  opaque values of 32 or more characters become `***`; `user:pass@` in absolute-form request
  targets and referrers is removed; Bearer and Basic values are redacted. Parameter **names** and
  non-secret values are kept, because they are the evidence (`?id=1' OR 1=1`).
- **Not redactable, so documented:** secrets embedded in the path itself (for example a
  password-reset token as a path segment) cannot be recognized. Operators can set
  `include_query = false`; they cannot hide the path.
- `raw` stays off by default (`include_raw`); when on, it is redacted and capped at 8192.
- **ReDoS and resource use:** no unbounded or nested quantifiers; every pattern is anchored and
  fuzzed with long adversarial inputs; the line cap bounds work per line. The backend rules'
  signature matching is likewise linear-time over bounded input (percent-decoding is bounded).
- **Least privilege** is unchanged from Day 12: a dedicated non-root user, read access through
  group or ACL only, 0700 state, `flock`, no capability, no signal sent to nginx. Rotation is
  nginx's and logrotate's job.
- **TLS verification stays on**, never a fallback to HTTP.
- **Privacy:** client IPs and user agents are personal data. They go only to the configured
  SOC-Lite endpoint; retention is the backend's concern and is out of scope here.

## Event volume implications

- The backend's limit of 600 events per key per minute is about **10 events per second**. A
  sustained 4xx rate above that (a scanner, a misconfigured client, a flood) cannot be delivered
  in real time. By design the collector does **not** sample or shed load: it backs off on 429,
  keeps its place, and the checkpoint lags behind the file. `pending_events` and the status file
  show the backlog. Nothing is lost while the log file exists; rotation faster than delivery
  can eventually produce a reported rotation gap, as in Day 12.
- `emit = "all"` on a busy site will exceed the limit almost immediately. Raise
  `SOC_INGEST_RATE_LIMIT_PER_MINUTE` deliberately, or do not enable it. With `all`, `events.high_volume`
  counts every request, so its `min_event_severity` must be raised; the documentation says so.
- Aggregation or sampling (one event for N requests) is a schema decision and is out of scope.
- Memory stays bounded by Day 12's backpressure: at most one poll's lines are held until confirmed.

## Detection responsibilities

| Concern | Where | How |
|---|---|---|
| Parsing, normalization, redaction, bounds | collector | decisions 3, 6; Security considerations |
| 401/403 bursts | backend, reused | `access.repeated_denied`, no change |
| Failed logins on configured login paths | backend, reused | decision 5, existing `auth.*` rules |
| Signatures, scanner agents, traversal | backend, new | `web.suspicious_requests` |
| 404 scanning | backend, new | `web.not_found_scan` |
| 5xx bursts | backend, new, disabled | `web.server_errors` |
| Request-rate anomalies | not built | needs `emit = "all"`; use `events.high_volume` |

## Assumptions to confirm against real nginx in the lab

Verified in Stage 4 (see the findings below): escaping, garbage and TLS-hello requests, the attempted
`$remote_user`, error-log wording and the IPv6 `client:` form, and unix-socket `$remote_addr`. Still open
for Stage 5: reopen and rotation behaviour and the read-access recipe.

- nginx's `\xNN` escaping of quotes and control bytes in `$request` and `$http_user_agent`.
- What a TLS handshake or binary garbage sent to the HTTP port looks like in the access log.
- `$remote_user` holding the *attempted* name on a failed basic-auth request.
- The exact error-log wording for the messages in `error_kind`, and the `client:` form for IPv6.
- `$remote_addr` for unix-socket listeners.
- Reopening behaviour after `nginx -s reopen` / `USR1` and after logrotate `create` and
  `copytruncate`.
- Default permissions of `/var/log/nginx` on Ubuntu 24.04 and Rocky Linux 9 (the read-access
  recipe in the documentation will be derived from observation, not assumed).

## Stage 1 refinements (implementation findings)

Details settled while implementing the parsers; none changes an approved decision.

- **IPv4-mapped clients.** A dual-stack nginx logs IPv4 clients as `::ffff:a.b.c.d`. The parser
  reports the IPv4 address and sets `ipv4_mapped`, so one client is one entity across Day 12 and
  Day 13 sources. This is the same address, not an invented one. Flagged for owner review.
- **Enclosure rules.** Variables that can contain spaces (`$request`, `$time_local`,
  `$http_referer`, `$http_user_agent`, `$upstream_response_time`) must sit inside `"..."` or
  `[...]` in a custom `log_format`; anything else is a startup configuration error. A bare closer
  inside such a field means unescaped quotes and the line is malformed.
- **`$remote_user` is anchored right to left.** It is the only free-text variable; everything
  before it is scanned left to right, everything after it right to left from the quoted fields, so
  a user name imitating a timestamp and request stays data (`suspicious_syntax` is set).
- **`escape=none` and `escape=json` are unsupported**: quotes are not escaped, so fields cannot be
  delimited safely.
- **Error-log trailer.** `, client: ...` is accepted only when the whole remainder is an ordered
  `client, server, request, subrequest, upstream, host, referrer` sequence with a valid IP first
  (at most 16 candidate markers). Otherwise no client is attributed and the line is flagged. The
  exact nginx wording is still an assumption to verify in the Stage 4 lab; `upstream` is validated
  but never copied.
- **Result types.** Web parsers return `WebParsed | Ignored | Failed`, separate from the Day 12
  `Parsed`/`AuthRecord`, until the pipeline is generalized in Stage 2. The two `RecordKind` web
  members are not yet mapped; `test_every_record_kind_is_mapped` excludes them until Stage 2.
- **Empty `$request`.** (Corrected in Stage 4.) nginx *does* log an empty request, `"" 400 0`, for a
  client that sent only a blank line. An empty enclosed field is therefore a parsed record flagged
  `malformed_request`, not a malformed line; an empty *token* (address, status) is still malformed.

## Stage 2 refinements (implementation findings)

- **One `[web]` table, not per-source options.** The pipeline has a single `EventMapper`, so the
  emission policy, `auth_paths`, `auth_failure_statuses`, `include_query` and `error_min_level` are
  global to all nginx sources. Per-source values remain `kind`, `log_format` (access only) and
  `timestamp_timezone` (error only; rejected for access, whose times carry an offset).
- **`include_query` defaults to true**: the redacted query is evidence. Set false to drop it.
- **Drop reasons.** `below_emit_threshold` (access) and `below_error_level` (error) join the
  existing reasons, so every line is parsed (queued or dropped), malformed (a failure reason),
  ignored (blank) or suppressed, and `lines_read` reconciles exactly.
- **Mapper shape.** `web_mapping.py` is pure (category, action, outcome, severity, metadata);
  `EventMapper` adds the fingerprint, `raw` and the host-address policy, so fingerprints, the
  no-invented-address rule and `raw` redaction are shared with Day 12. An error line without a
  client uses `host_ip` (`source_ip_is_host`) or is dropped and counted.
- **Pipeline** accepts `Parsed | WebParsed` through a small parser protocol; nothing else in
  delivery, checkpointing or the tailer changed.

## Stage 3 refinements (implementation findings)

**What the rules see.** `NormalizedEvent` gained `http_method`, `http_path` and `user_agent` (from
`metadata.method`, `path`, `user_agent`; bounded 16/512/256, control characters removed, case and
encoding preserved). The three `web.*` rules count only `category == web` and
`action == http_request`; error-log events and `web_login` events never reach them. The detection
scan projection (`events/repository.py`) had to be extended with those three metadata fields,
otherwise stored events reached the rules without a path (found by the end-to-end test, not by the
unit tests).

**Matching** is linear: the path is percent-decoded at most twice, lower-cased and checked with
`str` operations and set lookups; the user agent by substring. No regular expression is applied to
request data. Families: `traversal` (a `..` path segment, or `..;`), `sensitive_file` (`.env*`,
`.git`, `.svn`, `.hg`, `.aws`, `.ssh`, `.htpasswd`, `.htaccess`, keys, `wp-config*`,
`/etc/passwd`, `/etc/shadow`, `/proc/self/`, `/latest/meta-data`), `probe_path` (phpMyAdmin,
phpunit, cgi-bin, actuator and similar) and `scanner_agent` (sqlmap, nikto, masscan, ...). Generic
clients (curl, python-requests) and ordinary login pages are deliberately not signatures.

**Provisional thresholds** (all configurable per rule through the existing rules API; none is
backed by production traffic and all must be tuned against real logs and the benign baseline
before being relied on):

| Rule | Default | Window | Ladder (count -> severity) | Enabled |
|---|---|---|---|---|
| `web.suspicious_requests` | families: all four | 300 s | 3 low, 10 medium, 50 high | yes |
| `web.not_found_scan` | at least 10 distinct paths | 300 s | 15 low, 60 medium, 300 high (404 count) | yes |
| `web.server_errors` | 5xx responses | 300 s | 20 low, 100 medium, 500 high | **no** |

**Known limitations, stated plainly.**
- Only the path and user agent are inspected: a traversal or injection in a **query parameter** is
  not detected. Adding the query would extend `NormalizedEvent` beyond the approved scope.
- With the default `emit = "errors"`, a probe nginx answers with 200 is never sent, so it is
  invisible; `emit = "all"` is required to see it (and will exceed the ingest rate limit on a busy
  site).
- A user agent is client-chosen: a renamed scanner is not matched, and a match is weak evidence.
- `web.not_found_scan` counts exact paths; a scanner that appends a varying query to one path
  looks like one path.
- Behind a load balancer without realip every client shares one `source_ip` and these per-IP
  rules aggregate them (decision 4).
- The ATT&CK IDs were verified against attack.mitre.org on 2026-12-06. Alerts describe attempts, never confirmed exploitation (see `docs/mitre-attack.md`).

**Source registration.** The collector cannot read the server's `allowed_apps` (its key only
writes events), so it cannot fail a preflight on a mismatch; it makes the requirement visible
instead: `check-config` lists the `source_app` values the configuration sends, the startup log
repeats it, and a halt caused by a rejected `source_app` names those values and tells the operator
to add them in SOC-Lite. The collector never changes server permissions. An empty `allowed_apps`
allows every app.

## Stage 4 findings (real nginx lab, 2026-12-06)

Disposable containers labelled `com.soc-lite.lab=collector-day13`: Ubuntu 24.04 with the
distribution's nginx 1.24.0, and Rocky Linux 9 with nginx 1.20.1, each writing real files under
`/var/log/nginx`, a benign client and an attacker container with their own addresses, the verified-TLS
terminator and the real backend. `tests/lab/test_80_nginx.py` (32 tests, 16 per distribution) sends
280 genuine requests per distribution and reconciles them with the log, the parsers and the stored
events.

**Reconciled exactly.** 280 requests produced 280 access lines, in send order, with every client-observed
status equal to the logged status (the one connection that sent nothing produces no access line). The
collector read 436 (Ubuntu) / 437 (Rocky) lines; every one is parsed, dropped by policy, or a counted
failure; `events_rejected` is 0. Backend events equal the expected set exactly: 154 access events
(status >= 400, same status multiset) and every `warn`-or-higher error line (133 / 136).

**Corrections made because of the lab.**

- nginx logs `""` for a request line it never received; the parser rejected such lines outright. An empty
  quoted field is now a parsed record flagged `malformed_request`.
- nginx accepts several spaces after the method; the parser now tolerates them.
- Connection failures to an upstream (`while connecting to upstream`) were classified `other`; they are
  now `upstream_error`.

**Assumptions confirmed.** Access-log `escape=default` escapes `"`, `\` and control bytes, so a forged
`$remote_user` or user agent stays data; the forged-field line is flagged `suspicious_syntax`. The error log
is not escaped, and a request path imitating `, client: 10.9.9.9, server: x` never attributes the client
(Rocky serves such a request, Ubuntu refuses it). A Basic user name cannot contain `:`, so a forged
colon-bearing timestamp cannot be injected through it. Dual-stack sockets log `::ffff:a.b.c.d`, which is
unmapped to the IPv4 address with `ipv4_mapped=true`; native IPv6 is attributed as is. `X-Forwarded-For` is
never used. Secret query values, `userinfo` and referrer tokens never reach an event or `raw`.

**Behaviour differences between the distributions.** Rocky's nginx 1.20.1 serves a request whose target
contains a space or a control byte (404); Ubuntu's 1.24.0 answers 400. The two requests therefore differ
in status and in whether the error log carries the request text. Rocky's stock `access_log` format `main`
ends in `"$http_x_forwarded_for"`, which Stage 4 found the collector rejecting (every stock line a counted
`malformed_message`). Stage 5 accepts it as an ignored field (below); Ubuntu's default is `combined`. Log file ownership and permissions also differ between the
distributions; deriving the read-access recipe is the Stage 5 question.

**Limits and counted losses.** A 20 KiB request URI is logged on one line over the 16 KiB cap and is a
counted `line_too_long` failure; a unix-socket client logs `unix:` and is a counted `non_ip_source`
failure. nginx truncates an error-log line at 2048 bytes, so the error line for a 7000-character URI
loses its trailer: it is kept as a client-less `system` event attributed to the host, with no client
guessed. Malformed requests are `info` in the error log and therefore dropped by the default
`error_min_level = "warn"`; the access log carries them (status 400) and they are events.

**Detection on real events.** All three rules fired on the attacker (`web.server_errors` enabled for the
test) on both distributions; the benign client raised none. A benign mix of 88 events (40 responses of
404 over 8 distinct paths, three 401s and a 403) stayed below `min_distinct_paths = 10`. An earlier,
stricter benign run, 42 not-found responses over exactly 10 distinct paths within seconds, did raise
`web.not_found_scan`: the provisional threshold sits at what a broken-link burst or a crawler can
reach, so it needs tuning per site and the ADR's claim stays "provisional, not validated".

**A source that does not permit nginx.** The collector exits with status 5, names `nginx` and
`allowed_apps` and says the collector never changes server permissions; no event is confirmed
and `checkpoint.json` still holds offset 0.

## Stage 5 findings (rotation, recovery, least privilege, thresholds; 2026-12-06)

Evidence and procedures are in [day13-nginx-lab.md](../day13-nginx-lab.md); the decisions:

- **Rotation and recovery.** The Day 12 tailer was not changed. On both distributions, nginx `USR1`
  reopen, rename-and-create, `copytruncate`, four rapid rotations, rotation while the collector is down
  and the distribution's own `logrotate` lose and duplicate nothing (counted exactly through the real API).
  Backend paused or stopped, MongoDB cut, the web host's network cut, a real 429, SIGTERM, SIGKILL
  (including mid-delivery) and four TLS failures deliver exactly once and never move the checkpoint past
  an unconfirmed line. One case is a documented gap: two `logrotate` runs while the collector is down
  compress the file it was reading; the gap is reported, and readable *intermediate* rotated files newer
  than the lost one are also skipped (Day 12 behaviour, reported, not changed).
- **`$http_x_forwarded_for` is accepted as an ignored field.** It is matched for position only: never in
  the values a parser can read, never used for the client address, blanked to `[ignored]` in `raw`. The
  whitelist is otherwise unchanged (cookie, authorization, x-real-ip, x-forwarded-proto, any other
  header or argument variable is still refused at startup). Rejected alternative: a general "ignore any
  header" switch.
- **Least privilege.** The collector runs as uid 2000 with no capabilities. The nginx lab hosts need
  `CHOWN DAC_OVERRIDE FOWNER SETUID SETGID` (found by removing each candidate in turn); `KILL` was
  granted provisionally in Stage 4 and is not needed. Rocky needs a documented ACL for the collector
  user; Ubuntu needs only group `adm`.
- **Method evidence.** A method whose case was normalized keeps its original in `method_as_logged`.
- **Thresholds are not changed.** See the report: the defaults flag two benign patterns and miss a
  9-path scan and a slow scan; no single pair separates the benign crawler from a 30-path scan with any
  margin.

## Consequences

- A new `kind` is additive: existing Day 12 configurations behave exactly as before.
- The backend gains three rules and three normalized fields; no API, schema or Compose change.
- Under the default policy, SOC-Lite sees nginx's failures but not its successes. That is a real
  detection gap and is documented, not hidden.
- Custom formats outside the whitelist are rejected at startup, which costs flexibility and buys
  predictability.

## Known limitations (restated with evidence in [day13-nginx-lab.md](../day13-nginx-lab.md))

- Reverse-proxy client IPs unless realip or the PROXY protocol is configured; `X-Forwarded-For` is never
  used.
- Successful probes are invisible with the default `emit = "errors"`.
- `web.not_found_scan` at its provisional defaults flags a broken-asset page and a stale-sitemap crawler
  and misses a 9-path scan and a slow scan; distributed probing is not correlated across sources and was
  not exercised in the lab. Defaults were deliberately not changed.
- Day 12 tailer: when the checkpointed generation is gone (two `logrotate` runs while the collector is
  down), readable intermediate rotated files are skipped too; the gap is reported.
- The Mongo-backed contract tests (deduplication against a real unique index) run in CI and are skipped
  without `TEST_MONGODB_URI`; the lab's backend uses a real MongoDB, but those tests were not run locally.
- JSON log format and HTTP/3 specifics are not supported.
- The error log depends on a correctly configured `timestamp_timezone`.
- Lines over 16 KiB are counted failures; over 64 KiB they are cut by the tailer.
- Secrets in URL paths cannot be redacted.
- Load above the ingest rate limit is delayed, not dropped; there is no sampling.
- 403 on a login path may be authorization, not credentials (`auth_failure_statuses` is the knob).
- Rule thresholds are provisional and tuned on synthetic and lab data only; no real-world
  false-positive rate is claimed.

## Implementation stages

| # | Stage | Exit criterion |
|---|---|---|
| 0 | This ADR | approved by the owner |
| 1 | Access and error parsers, redaction, fuzz and adversarial tests | focused unit tests; no collector behaviour change for `auth` |
| 2 | Source `kind`, pipeline and mapper generalization, contract tests against the real `EventIn` | existing 982 + 32 tests still pass |
| 3 | Backend normalization and `web.*` rules | rule tests, MITRE mapping, benign baseline reported as synthetic |
| 4 | Nginx lab images, traffic, ground-truth reconciliation, genuine malformed requests | events reconcile exactly with real requests |
| 5 | Rotation, restart, outage, 429, TLS, non-root and capability validation | same standards as Day 12 |
| 6 | CI, documentation, final regression | CI green; limitations restated with evidence |

## Alternatives considered

- **Emit every request by default (B):** exceeds the ingest limit on any non-trivial site and
  makes `events.high_volume` noisy; rejected.
- **Collector-side tripwire list (C):** would put signature knowledge in two places; rejected.
- **Detect in the collector and send only verdicts:** loses the evidence and the backend's
  reusable, configurable rules; rejected.
- **Trust `X-Forwarded-For`:** spoofable by any client; rejected.
- **JSON log format first:** common but requires its own schema handling; deferred.
- **Official `nginx` image in the lab:** logs to `/dev/stdout`, which the collector refuses;
  rejected in favour of distribution packages with real log files.
