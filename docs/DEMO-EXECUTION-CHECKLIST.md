# Demo execution checklist

A step-by-step script for demonstrating SOC-Lite end to end, written from the Day 30 run. Every command was
run on Day 30 unless a step says otherwise. The demonstration uses synthetic traffic on one machine over plain
HTTP; say so when presenting. Expected timings come from that run (a Docker VM of about 4 GB).

Reference results for each step are in [FINAL-SYSTEM-VERIFICATION-REPORT.md](FINAL-SYSTEM-VERIFICATION-REPORT.md);
reference screenshots are in [day-30-evidence/](day-30-evidence/README.md), which is also the fallback if
something fails live.

## 0. Before you start (about 10 minutes, once)

- [ ] Docker with Compose v2 running; about 2 GB of free memory for the stack. If you also run your own
      SOC-Lite stack on port 8080, use another project name and `FRONTEND_PORT` (below) so nothing collides.
- [ ] Work in a clean checkout of the release commit, in the SOC-Lite repository.
- [ ] Decide the port, for example `18100`, and a project name, for example `soclite-demo`.
- [ ] Never run `docker compose down -v` on a stack you want to keep; it deletes its data.
- [ ] Read [KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md) so you can answer questions honestly.

## 1. Fresh Compose deployment (about 3 minutes)

The documented path is in [setup.md](setup.md) section 3. The demo variant keeps the secrets outside the repo
and the real `.env` untouched:

```bash
# generate an environment file from the template; fill the blank secrets with random values
cp .env.example /tmp/demo.env     # then set the three blank secrets and the two MONGO_* usernames,
                                  # and FRONTEND_PORT=18100 (do not print the file)
docker compose -p soclite-demo --env-file /tmp/demo.env config --quiet     # expect: no output
docker compose -p soclite-demo --env-file /tmp/demo.env up --build -d
docker compose -p soclite-demo --env-file /tmp/demo.env ps                 # wait: 3 of 3 "healthy"
```

- [ ] `config --quiet` prints nothing (it fails naming `SOC_JWT_SECRET` or `MONGO_APP_PASSWORD` if unset).
- [ ] mongo, backend and frontend all report `healthy` (the backend needs about 20 s after MongoDB).
- [ ] `curl http://127.0.0.1:18100/health` returns `{"status":"ok","service":"SOC-Lite","version":"0.1.0"}`.

Create the administrator. The command prompts for the password interactively; in a script, supply it on
standard input from a mode-600 file:

```bash
docker compose -p soclite-demo --env-file /tmp/demo.env exec backend \
  python -m app.cli create-admin --username demoadmin --email demoadmin@example.com
```

- [ ] Output ends with `created administrator 'demoadmin'`.
- [ ] A second administrator needs `--force` (used on Day 30 to create the account `labadmin` that the APORIA
      spec expects).

## 2. Show the console (about 2 minutes)

- [ ] Open `http://127.0.0.1:18100`. An unauthenticated deep link such as `/dashboard` redirects to `/login`.
- [ ] Sign in; reload the page; the session stays (the refresh cookie works because the Compose CORS origin
      follows `FRONTEND_PORT`).
- [ ] Show the empty dashboard, Incidents and Rules pages (22 rules; six are off by default).
      Reference: `day-30-evidence/01-login.png`, `02-incidents-empty.png`, `03-dashboard-fresh.png`.

## 3. Ingestion sources (about 2 minutes)

- [ ] Through the API as an admin (`POST /api/v1/sources`, then `POST /api/v1/sources/{id}/keys`; the Sources
      page lists them), create a source for APORIA
      (`kind: generic_http`, `allowed_apps: ["aporia-web", "aporia-admin"]`) and an ingestion key; the key is
      shown once. Create a second source of kind `agent` for the collector with `allowed_apps`
      `sshd, sudo, su, pam, nginx` and its own key.
- [ ] A request with a wrong or missing key returns 401; a valid key is accepted.
      Reference: `day-30-evidence/15-sources.png`.

## 4. APORIA to SOC-Lite (about 3 minutes)

APORIA stays unmodified. Its suites need a lab directory with the ingestion key and admin password; the
supported way is the script in the APORIA repository:

```bash
# in the APORIA repository (do not edit it)
IMAGE=<a built soc-lite backend image> LAB=/tmp/aporia-lab PROJECT=aporia-lab-e2e FRONTEND_PORT=18093 \
  scripts/soc-lab/stack.sh up                       # its own throwaway SOC-Lite stack with admin "labadmin"
LAB=/tmp/aporia-lab PROJECT=aporia-lab-e2e FRONTEND_PORT=18093 scripts/soc-lab/aporia.sh start
eval "$(LAB=/tmp/aporia-lab PROJECT=aporia-lab-e2e FRONTEND_PORT=18093 scripts/soc-lab/aporia.sh env)"
PW_FINAL_DEMO=1 npx playwright test --project=journeys final-demo
```

(This is the route used on Day 29. On Day 30 the same spec was run against the demo stack itself by building
the lab directory by hand and creating a `labadmin` administrator with `--force`.)

- [ ] Expect 4 tests passed in about 50 seconds: wrong key refused and right key accepted; a mixed attack by one
      account becomes one incident (INC-0001) and a bystander is not pulled in; the analyst UI through the
      lifecycle; dashboard, rules and filters agree with the API.
- [ ] The spec overwrites APORIA's committed evidence images. Afterwards run `git checkout -- docs` in the
      APORIA repository so it stays unchanged, and `scripts/soc-lab/aporia.sh stop`.
- [ ] The strict suites (`test:incidents`, `test:attack`) need a fresh stack each; running them on a stack that
      already holds other data can fail. `test:attack` also runs its analyst-UI spec before the simulation
      has data and fails once; re-run `attack-ui-analyst` alone. `test:incidents` scenario W is intermittent
      (see the verification report, section 6): if it fails, repeat on a new fresh stack.
- [ ] Show the events feed, alerts and INC-0001 in the UI. Reference: `day-30-evidence/final-demo/`.

## 5. Linux SSH and nginx collection (about 10 minutes, optional live)

Needs a Linux machine or container with real systemd. The Day 30 lab is the Day 29 image
(`collector/lab/systemd/Dockerfile`) with these packages added: `openssh-server openssh-client sshpass nginx`.
The container joins the stack's `public` Docker network so it can reach `http://frontend:8080`.

```bash
(cd collector && uv build --wheel --out-dir /tmp/wheel)
# build the lab image with the extra packages, then start it as in collector/lab/systemd/validate.sh
#   (docker run --network <project>_public --cgroupns=private --security-opt writable-cgroups=true
#    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -v /tmp/wheel:/wheel:ro <image>)
```

Inside it, install exactly as in [collectors.md](collectors.md) / `collector/README.md`: a virtualenv from
the wheel, an unprivileged `soc-collector` user in group `adm`, `/var/lib/soc-collector`, a key file (mode 600),
a `config.toml` with three sources (`/var/log/auth.log` with `timestamp_timezone = "UTC"`,
`/var/log/nginx/access.log` as `nginx_access`, `/var/log/nginx/error.log` as `nginx_error`),
`allow_insecure_http = true`, `host_ip` set to the container's address, and the unit from the README.

- [ ] `systemd-analyze verify` accepts the unit; `soc-collector check-config --check-sources` lists
      `sshd, sudo, su, pam, nginx` and reports every source ok as the service user.
- [ ] `systemctl enable --now soc-collector` and the service is `active`.
- [ ] Generate traffic from the container to its own address (not loopback):
  - 12 failed SSH password attempts (`sshpass -p <wrong> ssh ... demo@<address> true`), then one success;
  - about 23 `curl` requests to distinct missing paths, and about 12 requests to traversal, sensitive-file
    and scanner-agent paths (`curl --path-as-is -A sqlmap/1.7 http://<address>/../../../../etc/passwd`).
- [ ] `soc-collector status` shows events sent and 0 rejected (Day 30: 50 sent).
- [ ] Within about 75 seconds (the 60-second detection interval) four alerts appear
      (`auth.repeated_failed_login`, `auth.success_after_failures`, `web.suspicious_requests`,
      `web.not_found_scan`) and one incident groups them automatically (INC-0002, high, shared IP and
      account `demo`). Reference: `day-30-evidence/11-alerts.png`, `12-alert-detail-success-after-failures.png`,
      `14-incident-INC-0002-investigating.png`.

## 6. Incident lifecycle (about 3 minutes)

- [ ] Open the incident, read "Why these alerts are grouped" (the correlation reasons are listed per alert).
- [ ] Assign it, set investigating, add a note, then contain, resolve (a resolution type and a summary of at
      least 10 characters are required) and close (a closure note is required). Valid statuses:
      `open`, `investigating`, `contained`, `resolved`, `closed`.
- [ ] The timeline shows each step. Reference: `14-...investigating.png`, `17-incident-INC-0002-closed.png`.

## 7. Dashboard (about 2 minutes)

- [ ] The numbers match the API: events, open alerts, open incidents, alerts by severity, top source IPs and
      users, and the mean time to resolve after one incident is resolved. Day 30 values: 69 events, 7 open
      alerts, 1 open incident, severities 0 / 1 / 4 / 2, top IP 172.24.0.3 with 50 events, mean time to
      resolve 1 min. Reference: `18-dashboard-final.png`.

## 8. Recovery (about 2 minutes)

```bash
docker compose -p soclite-demo --env-file /tmp/demo.env restart backend mongo
```

- [ ] The stack returns to healthy; the counts are unchanged; the collector keeps delivering new events.

## 9. What to say about limits

- [ ] Plain HTTP on loopback; no TLS, no backup or rollback procedure, no production deployment, no scale test.
- [ ] Response actions are simulated only; nothing blocks an address or disables an account.
- [ ] Incidents can merge accounts that share an IP; authentication thresholds are per IP.
- [ ] Outside Compose, detection runs only on demand (default interval 0).
- [ ] The traffic was synthetic and generated on the same machine.

## 10. Teardown (only your own demo stack)

```bash
docker compose -p soclite-demo --env-file /tmp/demo.env down        # keeps the data volumes
# add -v only for a throwaway stack you are sure you want to delete
```

Remove only containers, volumes and networks carrying your own project label; never run a broad prune on a
machine that hosts other work. Delete the generated secret files yourself when you are finished.
