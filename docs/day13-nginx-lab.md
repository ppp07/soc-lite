# Day 13: nginx collector lab results and deployment requirements

Measured in a disposable Docker lab (label `com.soc-lite.lab=collector-day13`): Ubuntu 24.04 with
nginx 1.24.0 and Rocky Linux 9 with nginx 1.20.1, each running the distribution's own package, real
log files, the collector as the unprivileged user `soc-collector` (uid 2000), verified TLS and the real
backend. Design: [ADR-0015](adr/0015-nginx-collector.md). Tests: `collector/tests/lab/test_80_*`,
`test_81_*` and `test_82_*` (run with `SOC_LAB_LABEL_VALUE=collector-day13 pytest -m lab`).

## Deployment requirements

### Reading the logs as a non-root user

| | Ubuntu 24.04 (nginx 1.24.0) | Rocky Linux 9 (nginx 1.20.1) |
|---|---|---|
| `/var/log/nginx` | `root:adm 0755` | `root:root 0711` (no listing) |
| Logs as shipped / after `logrotate` (`create`) | `www-data:adm 0640` | `nginx:root 0640` |
| What the collector user needs | membership of group `adm` (nothing else) | an ACL, below |
| Without it | `no usable log source`, exit 3 | the same; after a rotation, the new log is silently unreadable |

Rocky: the package leaves nothing a non-root user can read once `logrotate` has re-created the logs,
and the directory cannot even be listed (the collector looks for rotated siblings by listing it). Grant
read with POSIX ACLs; they survive `logrotate` because of the default entry
(`collector/lab/images/nginx-common/grant-collector-read.sh`):

```sh
setfacl -m  u:soc-collector:rx /var/log/nginx
setfacl -d -m u:soc-collector:r /var/log/nginx          # files created later inherit it
setfacl -m  u:soc-collector:r /var/log/nginx/*.log*     # files that exist now
```

Verified after a real `logrotate`: the re-created `nginx:root 0640` logs stay readable. If a source
becomes unreadable while running, the collector reports it (source problem) and resumes without loss once
read access returns. Run the collector with `NoNewPrivileges=yes` under systemd (the lab's `docker exec`
does not set it: `NoNewPrivs: 0`).

The collector process was measured holding **no capabilities** (`CapInh/Prm/Eff/Amb` all zero), uid 2000.
No container in the lab is privileged or holds `SYS_ADMIN`.

### Capabilities (lab hosts; provisional for production)

Each candidate was removed in turn from a container that was then asked to start nginx, serve a request,
run the distribution's `logrotate`, reopen its logs and let the collector user read them. Result, identical
on both distributions: **`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID`** are required;
**`KILL`, `NET_BIND_SERVICE`, `SYS_CHROOT`, `DAC_READ_SEARCH` are not** (the lab listens on 8080 and
signals nginx as root, the master's own user). These describe the lab's nginx running as root in a
container with `--cap-drop=ALL`; a real host that binds port 80 or 443 also needs `NET_BIND_SERVICE` or a
redirect, and a host that is not capability-restricted has no such question. Treat the list as the
measured minimum for this container layout, not as a hardening recommendation for every deployment.

### Rotation

Verified on both distributions, counted exactly through the real events API (no event missing, none
twice, `rotation_gaps` 0): `kill -USR1` reopen in place; rename + `USR1`; rename with an unread tail
(collector stopped); `copytruncate` caught up and with an unread tail; four rotations while the collector
is not looking; rotation while the collector is down; the distribution's own `logrotate` with content.

Lab accommodation: Ubuntu's `postrotate` is `invoke-rc.d nginx rotate`, which a container without an init
system refuses (`policy-rc.d`), so nginx never reopened. The test runs the package's own `logrotate`
file with only that command replaced by `kill -USR1 $(cat /run/nginx.pid)`, which is what the init script
does. Rocky's file already uses `kill -USR1`.

Known gap (reported, not hidden): if `logrotate` runs **twice** while the collector is down, the file it
was reading is compressed (`delaycompress` protects only one rotation), the data in it is unrecoverable
and `rotation_gap` is counted. The lines written *after* it, including those in a still-readable
`.1` file, were also not delivered (5 of 5 on both distributions): when the checkpointed generation is
gone, Day 12's tailer starts the current file from its beginning and does not walk intermediate rotated
files. That is Day 12 behaviour; it was not changed here. Keep downtime shorter than one rotation period.

### Rocky's stock log format

Rocky's `main` format ends in `"$http_x_forwarded_for"`. It is now accepted as an **ignored** field:

```toml
[[sources]]
path = "/var/log/nginx/access.log"
kind = "nginx_access"
log_format = '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$http_x_forwarded_for"'
```

The value is matched for position and discarded: it is not in anything a parser can read, never used for
the client address (always the socket peer), never in metadata, and blanked to `[ignored]` in `raw`.
Every other header variable (`$http_cookie`, `$http_authorization`, `$http_x_real_ip`, ...) is still
refused at startup. Lab proof: a request with `X-Forwarded-For: 203.0.113.250, 10.1.1.1` is in the real
Rocky log line; the stored event has the real client as `source_ip` and neither address in the event,
its metadata or its `raw`.

## Failure and recovery (Ubuntu host; the logic does not depend on the distribution)

Each case: no event lost, none stored twice, and the checkpoint never ahead of what the server confirmed.

| Case | Result |
|---|---|
| Backend paused / stopped | stalls and retries, checkpoint unchanged, delivers exactly once on return |
| MongoDB unreachable | retryable server error, same |
| Web host cut from the network | survived, same |
| HTTP 429 with `Retry-After` (700 requests, 600/min limit) | waited out, exact |
| SIGTERM during an outage | exit 0, checkpoint unchanged, restart delivers exactly once |
| SIGKILL during an outage | exit 137, checkpoint unchanged, restart delivers exactly once |
| SIGKILL mid-delivery (between two 429 waves, partly confirmed) | restart sends exactly the rest |
| TLS: untrusted CA, wrong name, expired, TLS to a plain port | exit 5, nothing sent, no HTTP fallback, checkpoint not advanced |

## Detection thresholds (`web.not_found_scan`)

Eight patterns, each from its own source address through real nginx, collector and backend. Benign
patterns are **synthetic**; this is evidence about behaviour, not a production false-positive rate.
Default: 15 hits (first tier) and 10 distinct paths in 300 s. The offline model of the rule agreed with the
real backend for all eight patterns at the defaults.

| Pattern | Benign? | Peak 404 hits / distinct paths in 300 s | Default rule |
|---|---|---|---|
| Page with 12 broken assets, reloaded 3x | benign | 36 / 12 | **fires (false positive)** |
| Crawler with 20 stale sitemap URLs in 220 requests | benign | 20 / 20 | **fires (false positive)** |
| One missing file retried 150 times | benign | 150 / 1 | quiet (as designed) |
| Six mistyped URLs | benign | 6 / 6 | quiet |
| Scan, 150 distinct paths, fast | malicious | 150 / 150 | fires |
| Scan, 30 distinct paths, fast | malicious | 30 / 30 | fires |
| Scan, 9 distinct paths | malicious | 9 / 9 | **missed** (below 10) |
| Scan, 18 paths, one per 25 s (7.5 min) | malicious | 13 / 13 | **missed** (below 15 hits in any window) |

Sweep over the measured peaks (false positives / missed malicious): `hits>=30, distinct>=30` is the only
tested pair with no benign pattern firing that still catches the 30-path scan, and it catches it **exactly
at the edge**; `hits>=30, distinct>=15` also clears both benign patterns. Raising `hits` to 50 loses the 30-path scan. No pair in the grid also catches the 9-path or the
slow scan: those are limits of a per-IP, per-window count, not of the numbers.

**Recommendation (defaults unchanged).** Keep 15/10 as the shipped provisional default: it is the
sensitive setting, and the two false positives are patterns an operator can recognize (a broken page, a
crawler). For a site with crawlers or known broken assets set `min_distinct_paths` to 15-20 and the first
severity tier to 30 (`PATCH /rules/web.not_found_scan`); expect to miss scans of fewer paths. Do not tune
below the benign peak of *that* site, which is measured with the baseline in `test_82`. A ratio of 404s
to all requests would separate the crawler (9 % 404) from a scan (100 %), but needs `emit = "all"`; that
is a possible follow-up, not a Stage 5 change. The slow scan was measured as missed. Distributed probing (many sources, each below the threshold)
was **not exercised** in the lab (it needs many source addresses); the rule is per source IP, so by
construction it does not correlate sources. `web.suspicious_requests` raised nothing on any of these benign patterns.

## Other behaviour

- Malformed-request accounting is unchanged: such lines are counted, never dropped silently.
- `error_min_level` remains configurable (`warn` by default; malformed-request messages are `info`).
- nginx truncates an error-log line at 2048 bytes; the trailer (`client:`, `request:`) of a line for a very
  long request is lost, so no client is attributed and the event is a client-less `system` event for the
  host. The access log still carries the request.
- A lower-case or mixed-case method is upper-cased in `method`; the original is kept in
  `method_as_logged` only when upper-casing changed it.
