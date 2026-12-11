# soc-collector

Log collector for SOC-Lite. A separate process that reads Linux authentication logs
(`/var/log/auth.log` or `/var/log/secure`: sshd, sudo and PAM records) and, from Day 13, Nginx access
and error logs, and sends normalized events to `POST /api/v1/ingest/events`. Standard library only. Design: `docs/adr/0014-linux-collector.md` (authentication) and `docs/adr/0015-nginx-collector.md` (Nginx).

**Status: Day 12 (merged) and Day 13 (Nginx, Stages 0-6) complete and merged (#40).** Configuration, credentials, timestamps, parsers,
event mapping, the tailer with crash-safe checkpoints, the HTTP sender with retries and metrics, the
`run`, `status` and `check-config --check-sources` commands, a Docker lab that validated it against
real sshd/sudo/su/PAM on Ubuntu 24.04, Rocky Linux 9 and 8, and a CI job. Results and known gaps:
`docs/day12-collector-lab.md`.

```bash
cd collector
uv sync
SOC_COLLECTOR_API_KEY_FILE=/path/to/key uv run soc-collector check-config --config config.example.toml
```

The API key is never a command-line argument and never lives in the configuration file.

## Running

```bash
export SOC_COLLECTOR_API_KEY_FILE=/path/to/key        # mode 0600, owned by the collector user
soc-collector check-config --config config.toml --check-sources
soc-collector run --config config.toml                 # until SIGINT / SIGTERM / SIGHUP
soc-collector status --config config.toml              # read-only; safe while it runs
```

Exit codes: `0` clean stop, `2` invalid config, `3` startup failure, `4` another instance is running,
`5` **permanent delivery halt** (do not restart automatically; read `status`, fix the cause, restart),
`70` unexpected failure. A halt never loses data: nothing unconfirmed is committed, and a restart resends
it (the backend de-duplicates). Run as a dedicated user that can read the logs, not as root. `state_dir`
must be on a local filesystem (the single-instance lock is an `flock`). Shutdown waits for an in-flight
request, at most `server.timeout_seconds`. See `docs/adr/0014-linux-collector.md`.

## Deployment checklist

1. **Service user.** Create a dedicated unprivileged user (not root, no login shell, no
   capabilities needed). Give it read access to the log, not write: on Debian/Ubuntu add it to
   group `adm`; on RHEL-family systems `/var/log/secure` is root-only, so grant `setfacl -m
   u:soc-collector:r /var/log/secure`. Check that logrotate keeps the ACL (tested on Rocky 9:
   it does with `create`).
2. **State directory** on a local filesystem (the lock is `flock`), mode 0700, owned by that user.
3. **API key** in a 0600 file owned by that user, passed with `SOC_COLLECTOR_API_KEY_FILE`. Create
   the key in SOC-Lite for a source whose allowed apps include every application the collector sends (`sshd`, `sudo`, `su`, `pam` and `nginx`; `check-config` prints the exact list for your configuration).
4. **TLS.** Use an `https://` URL. For a private CA, point the process at the CA bundle with the
   standard `SSL_CERT_FILE`. The collector verifies the chain and name, never falls back to HTTP,
   and treats a TLS failure as a permanent halt (exit 5).
5. **`host_ip`** must be set to the machine's own address, or local (sudo/su/PAM) events cannot
   be published (ADR-0014).
6. `soc-collector check-config --config config.toml --check-sources`, then `run`. Alert on
   `soc-collector status` exit codes (1 degraded, 5 halted, 3 no status).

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

Example systemd unit. **Validated on Day 29 in a real systemd (PID 1) inside an Ubuntu 24.04 container**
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

## Nginx logs (Day 13)

Add `[[sources]]` entries with `kind = "nginx_access"` or `"nginx_error"` (see `config.example.toml`); the
default kind is `auth`, so Day 12 configurations are unchanged. Register `nginx` in the source's
`allowed_apps`, or the server rejects the events and the collector halts with an instruction. Reading the
logs as the unprivileged collector user needs `adm` membership on Ubuntu and an ACL on Rocky Linux;
requirements, measured capabilities and results: `docs/day13-nginx-lab.md`.

By default only responses with status >= 400 (and requests nginx could not parse) become events.

## Known gaps (details in `docs/day12-collector-lab.md` and `docs/day13-nginx-lab.md`)

- Nginx: successful (2xx/3xx) requests are not emitted by default (`web.emit = "errors"`), so a probe that
  succeeds is invisible to the web rules; `emit = "all"` exceeds the ingest rate limit on a busy site.
- `web.not_found_scan` at its provisional defaults flags a broken-asset page and a crawler with stale
  links, and misses a 9-path scan and a slow scan; distributed probing is not correlated across sources.
- When the checkpointed log generation is gone (two rotations while the collector is down), readable
  intermediate rotated files are skipped as well as the lost one. The gap is reported.
- nginx truncates error-log lines at 2048 bytes; client attribution can be lost for very long requests.

- util-linux `su` (RHEL family) writes only PAM lines, so su is not reported there.
- A sudo prompt aborted after one wrong password is in the log but produces no event.
- copytruncate rotation loses the lines written between the copy and the truncate.
- journald is not read; files only.

## Tests

```bash
uv run pytest                      # unit tests: standard library only, no backend needed

# Process tests (real signals and exit codes against loopback servers; temporary directories only):
uv run pytest tests/process

# Docker lab (opt-in; Docker required; about 14 minutes; removes only soccollab-* resources):
uv run pytest -m lab tests/lab

# Day 13 nginx lab (opt-in; disposable resources labelled collector-day13; roughly 45 minutes in all):
SOC_LAB_LABEL_VALUE=collector-day13 uv run pytest -m lab \
  tests/lab/test_80_nginx.py tests/lab/test_81_nginx_reliability.py tests/lab/test_82_web_thresholds.py

# Contract tests against the REAL backend code (EventIn, ingestion, every detection rule):
PYTHONPATH=src:../backend uv run --project ../backend pytest tests/contract
# ...and the real MongoDB deduplication index (throwaway database, dropped afterwards):
TEST_MONGODB_URI=mongodb://127.0.0.1:27018 PYTHONPATH=src:../backend \
  uv run --project ../backend pytest tests/contract
```
