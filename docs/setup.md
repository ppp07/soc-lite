# Setup guide

How to run SOC-Lite locally, either from source (backend and frontend on your machine) or as the full
Docker Compose stack. Variable names are listed here; their meaning, defaults and validation are in
[configuration.md](configuration.md). Contribution workflow and coding standards are in
[development.md](development.md); the system design is in [architecture.md](architecture.md).

SOC-Lite is a learning and demonstration platform. The Compose stack serves plain HTTP on `127.0.0.1` and is
not a production deployment.

## 1. Prerequisites

Versions come from the files named in the last column.

| Tool | Version | Needed for | Source |
|---|---|---|---|
| Python | 3.12 or newer (`.python-version` pins `3.12`; the images use `python:3.12-slim-bookworm`) | backend, collector | `backend/pyproject.toml` (`requires-python = ">=3.12"`), `collector/pyproject.toml`, `backend/.python-version`, `backend/Dockerfile` |
| uv | any recent release; the backend image copies uv `0.13`, CI uses `astral-sh/setup-uv` | installs the locked Python dependencies | `backend/Dockerfile`, `.github/workflows/ci.yml`, `backend/uv.lock`, `collector/uv.lock` |
| Node.js | 22.22.0 or newer (the frontend image builds on `node:22-alpine`) and npm | frontend | `frontend/package.json` (`engines.node`), `frontend/Dockerfile` |
| Docker with Compose v2 | a Docker Engine that supports the `docker compose` plugin and the top-level `name:` key | full stack, throwaway test MongoDB | `docker-compose.yml`, `.github/workflows/ci.yml` |
| MongoDB | 8 (image `mongo:8`) | all data; integration tests | `docker-compose.yml`, CI service container |
| Git; GitHub CLI (`gh`) | any | clone, pull requests (`gh` is optional) | [development.md](development.md) |

There is no `.nvmrc`. CI reads the Node version from `frontend/package.json` (`node-version-file`).
The frontend has no Python dependency and the collector has no third-party runtime dependency (standard
library only).

## 2. Local development (from source)

### 2.1 Get the code and install dependencies

```bash
git clone <repository-url> soc-lite && cd soc-lite

cd backend  && uv sync   && cd ..      # locked backend dependencies, including dev tools (.venv)
cd frontend && npm ci    && cd ..      # locked frontend dependencies
cd collector && uv sync  && cd ..      # optional: only if you work on the collector
```

`uv sync` creates `backend/.venv`. CI runs `uv sync --frozen` and `npm ci`, which fail rather than change the
lock files.

### 2.2 Configure

```bash
cp .env.example .env        # git-ignored
```

The backend reads `.env` and `../.env`, so running it from `backend/` uses the repository-root file. For
running outside Compose you need at least:

| Variable | Why |
|---|---|
| `SOC_MONGODB_URI` | The API starts without it (it logs `db.not_configured`), but every endpoint that needs the database answers 503. Use the application user, never root. Example shape: `mongodb://localhost:27017/soclite?authSource=soclite` |
| `SOC_MONGODB_USERNAME`, `SOC_MONGODB_PASSWORD` | Only if your MongoDB requires authentication; set both or neither |
| `SOC_JWT_SECRET` | Optional in development: an ephemeral key is generated and every restart invalidates sessions. Set a value of at least 32 characters to keep sessions across restarts |
| `SOC_DETECTION_INTERVAL_SECONDS` | `0` by default, which means detection runs only on demand (`POST /api/v1/detection/run` or `python -m app.cli detect`). `.env.example` sets `60` |
| `SOC_CORS_ALLOWED_ORIGINS` | The default `http://localhost:5173` already matches the Vite dev server |

The `MONGO_*` and `FRONTEND_PORT` entries in `.env.example` are for Compose only; the backend ignores them.

### 2.3 Database

Any reachable MongoDB 8 works. The simplest disposable option is the helper the tests use:

```bash
scripts/test-mongo.sh up      # prints an export line; MongoDB on 127.0.0.1:27018, no auth, data in tmpfs
scripts/test-mongo.sh down    # removes it (and its data)
```

It is documented as throwaway (no authentication, no volume), so data is lost when it stops and it must
never hold real data. For persistent data use your own MongoDB, or the Compose stack.

There is no migration step. Indexes (including the events TTL index driven by `SOC_EVENT_RETENTION_DAYS`) are
created idempotently when the API first reaches the database, and by every CLI command that touches it.
Creating the least-privilege MongoDB user is a Compose concern (section 3.2).

### 2.4 Run

```bash
# backend: http://localhost:8000/health  (interactive docs at /docs outside production)
cd backend
uv run uvicorn app.main:app_factory --factory --reload

# frontend, in a second terminal: http://localhost:5173
cd frontend
npm run dev
```

The Vite dev server proxies `/api` and `/health` to `http://localhost:8000` (override with
`VITE_DEV_PROXY_TARGET`). Start the backend first.

### 2.5 First administrator and operator CLI

There is no public registration. Create the first administrator with the CLI (from `backend/`, with the same
`SOC_*` environment):

```bash
uv run python -m app.cli create-admin --username <name> --email <email>
```

The password is read from an interactive prompt (twice), never from arguments or the environment. The command
refuses to run when an active administrator already exists unless `--force` is given. Further users and API
keys are created through the API or the UI by that administrator.

All CLI commands (`uv run python -m app.cli --help`):

| Command | Purpose |
|---|---|
| `create-admin --username U --email E [--force]` | Create the first administrator |
| `reset-admin-password --username U` | Set a new password for an existing active administrator; revokes its sessions and clears any lockout |
| `detect` | Run every enabled detection rule once; exits non-zero if any rule or detection errored |
| `correlate` | Group related alerts into incidents once |
| `response-recover` | Close out simulated playbook runs left half-way by a restart |
| `seed-playbooks --username U` | Install the starter simulated playbooks as an existing active administrator |
| `ml-train --data synthetic\|stored [--days N]` | Train, register and activate an anomaly model (`--days` default 14, capped to 1 to 90, used with `stored`) |
| `ml-score` | Run one ML scoring pass (advisory alerts only) |

A CLI run is a separate process: it does not publish live-update hints, so the dashboard picks up its
alerts on its next refresh.

### 2.6 Tests, lint, types, formatting

Backend (from `backend/`):

```bash
uv run pytest --cov                       # tests; MongoDB-backed tests are skipped unless TEST_MONGODB_URI is set
uv run ruff check .                       # lint
uv run ruff format --check .              # formatting check (use `uv run ruff format .` to fix)
uv run mypy                               # strict type check (app and tests)
```

For the MongoDB-backed tests:

```bash
scripts/test-mongo.sh up
export TEST_MONGODB_URI=mongodb://127.0.0.1:27018
(cd backend && uv run pytest --cov)
scripts/test-mongo.sh down
```

CI runs the same four commands with a `mongo:8` service container on `localhost:27017`, plus a `pip-audit`
of the runtime lock file.

Frontend (from `frontend/`):

```bash
npm run format:check      # Prettier (npm run format to fix)
npm run lint              # ESLint
npm run typecheck         # tsc -b
npm test                  # Vitest, single run (npm run test:watch, npm run test:coverage)
npm run build             # typecheck and production build into dist/
```

Collector (from `collector/`):

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run pytest tests/unit tests/process        # what CI runs; standard library only
# contract tests against the real backend code and MongoDB (as CI does):
#   uv sync --frozen --project ../backend
#   SOC_CONTRACT_REQUIRED=1 TEST_MONGODB_URI=... PYTHONPATH=src:../backend \
#     uv run --frozen --project ../backend pytest tests/contract -p no:cacheprovider
```

The Docker labs under `collector/tests/lab` are opt-in and take 15 to 45 minutes; see `collector/README.md`.

### 2.7 Running the collector

The collector is a separate process that follows log files and posts events to the ingest endpoint. It needs a
source and an API key created in SOC-Lite first (section 3.5), then:

```bash
cd collector
cp config.example.toml config.toml          # edit server.url, state_dir, sources
export SOC_COLLECTOR_API_KEY_FILE=/path/to/keyfile      # mode 0600; or SOC_COLLECTOR_API_KEY
uv run soc-collector check-config --config config.toml --check-sources
uv run soc-collector run --config config.toml
uv run soc-collector status --config config.toml
```

Settings are in [configuration.md](configuration.md#3-collector-settings); behaviour in
[collectors.md](collectors.md).

## 3. Docker setup

### 3.1 Required variables

```bash
cp .env.example .env
```

Set these in `.env`; Compose refuses to start when one is empty (the error names the variable):

| Variable | Notes |
|---|---|
| `MONGO_INITDB_ROOT_USERNAME`, `MONGO_INITDB_ROOT_PASSWORD` | MongoDB administrator, created on first start of an empty volume. Never used by the application. The template suggests `openssl rand -base64 24` |
| `MONGO_APP_USERNAME`, `MONGO_APP_PASSWORD` | Least-privilege application user (`readWrite` on `MONGO_APP_DB`) |
| `SOC_JWT_SECRET` | At least 32 characters; the template suggests `openssl rand -base64 48` |
| `SOC_CORS_ALLOWED_ORIGINS` | Not required. Compose derives it from `FRONTEND_PORT` (`http://localhost:<port>` and `http://127.0.0.1:<port>`; Day 29 fix, verified in a browser). Set it only for another host name or a reverse proxy, and list the exact origin the browser uses |

Optional: `MONGO_APP_DB` (default `soclite`), `FRONTEND_PORT` (default `8080`), and the other forwarded
`SOC_*` variables listed in [configuration.md](configuration.md#4-docker-compose-variables).

### 3.2 Start, verify, operate

```bash
docker compose config --quiet            # validate; prints nothing when valid and the variables are set
docker compose up --build -d             # build and start mongo, backend, frontend
docker compose ps                        # all three should become "healthy"
curl -sf http://localhost:8080/health    # liveness, proxied to the backend by nginx
curl -sf http://localhost:8080/api/v1/health
docker compose logs -f backend           # follow logs (also: mongo, frontend)
docker compose restart backend           # restart one service
docker compose down                      # stop; named volumes are kept
docker compose down -v                   # stop AND delete the volumes (MongoDB data, ML models)
```

Facts that shape these commands (from `docker-compose.yml`):

- Start-up order is enforced by health checks: `mongo` (a `mongosh` ping, 20 s start period) then `backend`
  (a stdlib HTTP probe of `/health`) then `frontend` (a `wget` probe of `/`).
- Only the frontend publishes a port, on `127.0.0.1:${FRONTEND_PORT:-8080}`. MongoDB and the backend have no
  published ports. `/ready` (which also checks MongoDB) is not proxied by nginx; to read it:
  `docker compose exec backend python -c "import urllib.request as u; print(u.urlopen('http://127.0.0.1:8000/ready').read().decode())"`
  (a 503 raises an error and means not ready).
- Volumes: `mongo-data` (database files) and `ml-models` (ML model artifacts). Both survive `down` and
  `restart` and `up --build`; only `down -v` or `docker volume rm` deletes them.
- MongoDB credentials are applied only when the data volume is first created. For a volume that already
  exists, run `scripts/create-mongo-app-user.sh` once (it adds or updates the application user and never
  drops data; it reads `.env` and execs into the running `mongo` service). Changing the root password later
  needs `down -v` (data loss) or a manual change inside MongoDB.
- Images are not rebuilt automatically after a code change: use `docker compose up --build -d`.
- To reach the backend directly for debugging, add a git-ignored `docker-compose.override.yml` with
  `services: { backend: { ports: ["127.0.0.1:8000:8000"] } }`.

### 3.3 First administrator

```bash
docker compose exec backend python -m app.cli create-admin --username <name> --email <email>
```

This prompts for the password (needs an interactive terminal, which `docker compose exec` allocates by
default). Sign in at `http://localhost:8080`.

### 3.4 Optional features in Compose

- GeoIP: mount your own MMDB file (see the commented volume in `docker-compose.yml`) and set `SOC_GEOIP_DB_PATH`
  to the in-container path.
- ML: `docker compose exec backend python -m app.cli ml-train --data synthetic` (a demo model on simulated
  data), then set `SOC_ML_ENABLED=true` (and optionally `SOC_ML_INTERVAL_SECONDS`) and recreate the backend
  with `docker compose up -d`.
- Starter playbooks: `docker compose exec backend python -m app.cli seed-playbooks --username <admin>`.

### 3.5 Create an ingestion source and API key

Ingestion needs an API key bound to a registered source, created by an administrator. In the UI use
Sources (analyst and above can view; creating is admin only). Through the API (via the nginx entry point):

```bash
BASE=http://localhost:8080/api/v1

# 1. sign in (prompts keep the password out of shell history); the response holds an access_token
read -rs PW
TOKEN=$(curl -s "$BASE/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"<name>\",\"password\":\"$PW\"}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')

# 2. register a source; allowed_apps limits which source_app values it may send (lower case)
curl -s "$BASE/sources" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"my-source","kind":"agent","allowed_apps":["sshd","nginx"]}'     # note the returned id

# 3. issue a key for it; the full key is shown once only
curl -s "$BASE/sources/<source_id>/keys" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"collector-key"}'
```

Source `kind` is one of `generic_http`, `agent`, `syslog_forwarder`, `webhook`, `other`. Send events with
the key in an `X-API-Key` header to `POST /api/v1/ingest/events`; see [api-reference.md](api-reference.md)
for the request format. Store the key in a secret file, never in the repository.

## 4. Troubleshooting

Each entry is derived from the code or from earlier reports (`docs/day18-hardening-report.md`,
`docs/development.md`, the collector README).

| Symptom | Cause and fix |
|---|---|
| `required variable ... is missing` when running `docker compose` | A required variable in section 3.1 is empty. Create `.env` from `.env.example` and set it |
| `port is already allocated` on 8080 | Another program uses the port. Set `FRONTEND_PORT` in `.env` and run `docker compose up -d`. The UI is then at that port; the Compose CORS default follows `FRONTEND_PORT`, so nothing else needs changing (set `SOC_CORS_ALLOWED_ORIGINS` only for another host name or proxy) |
| Backend logs `db.startup_failed`, `/ready` returns `not_ready`, `Authentication failed` | The application user does not exist on this volume. Run `scripts/create-mongo-app-user.sh` |
| Mongo authentication fails after you changed a password in `.env` | The existing volume keeps the old credentials (the init script runs only on an empty volume). For the app user run `scripts/create-mongo-app-user.sh`; for the root user a reset needs `docker compose down -v` (deletes data) |
| A service stays `unhealthy` | `docker compose logs <service>`. The backend waits for MongoDB, which needs about 20 s on first start |
| Login returns **429** with `Retry-After` | The login limiter allows `SOC_LOGIN_RATE_LIMIT_PER_MINUTE` attempts (default 10) per client IP per minute. Wait the stated seconds. The limiter is in memory, so restarting the backend (`docker compose restart backend`) clears it. In Compose, nginx sets `X-Forwarded-For` and `SOC_TRUSTED_PROXIES` covers private ranges, so clients are counted separately; with an empty `SOC_TRUSTED_PROXIES` behind a proxy everyone shares the proxy's address and one limit |
| Login returns **401** although the password is right | After `SOC_LOGIN_MAX_FAILURES` (default 5) wrong passwords the account is locked for `SOC_LOGIN_LOCKOUT_MINUTES` (default 15), and the response is the same 401 as for a wrong password. Wait, or for an administrator run `python -m app.cli reset-admin-password --username <name>`, which clears the lockout |
| Signed in, but a page reload sends you back to the login page (or the browser console shows a 403 from `/auth/refresh`) | The session is restored from the `soc_refresh` cookie through `/auth/refresh`, which rejects any request whose `Origin` is not in `SOC_CORS_ALLOWED_ORIGINS`. The Compose default now covers `localhost` and `127.0.0.1` on `FRONTEND_PORT`, so this appears only when you open the UI through another host name or proxy: set `SOC_CORS_ALLOWED_ORIGINS` to that exact origin (no path) in `.env` and run `docker compose up -d`. In non-Compose runs without `SOC_JWT_SECRET` a restart invalidates tokens; in production mode the cookie is `Secure` and is not returned over plain http |
| One 401 from `/auth/refresh` in the console on the login page | Expected when no session cookie exists (noted in the day 18 report) |
| Deep link such as `/alerts` returns 404 | You are using a server without the SPA fallback (for example another static server). The Docker image and `npm run dev` serve the fallback |
| UI shows an API error state | `curl http://localhost:8080/health` and `docker compose logs backend` |
| UI does not reflect a code change | Rebuild: `docker compose up --build -d` |
| No alerts appear although events are stored | Outside Compose `SOC_DETECTION_INTERVAL_SECONDS` defaults to `0` (off): run `python -m app.cli detect` or set an interval. Check the Rules page: the long-horizon (slow brute force, password spray, distributed brute force), geo (`auth.new_country_login`, `auth.impossible_travel`) and `web.server_errors` are disabled by default, and the geo rules need `SOC_GEOIP_DB_PATH` |
| Events API returns 401 on ingest | The key is wrong, revoked or expired, or its source is disabled; all look the same to the caller. More than 20 failed key attempts per minute from one address produce 429 |
| Ingest returns 207 or 422 with `source_app is not permitted for this source` | The source's `allowed_apps` does not contain the event's `source_app`. Add the app on the Sources page (or via `PATCH /api/v1/sources/<id>`) |
| Ingest returns 429 | Per-key limit `SOC_INGEST_RATE_LIMIT_PER_MINUTE` (default 600 events per minute, counted in events). The collector waits out `Retry-After` and resumes without loss; a large backlog triggers this |
| Collector cannot read the log (permission denied) | Run it as a dedicated non-root user that can read the file. On Debian and Ubuntu add the user to group `adm`; on RHEL-family systems `/var/log/secure` is root-only, so grant `setfacl -m u:soc-collector:r /var/log/secure` (check that logrotate keeps the ACL). Verify with `soc-collector check-config --config config.toml --check-sources` |
| Collector exits with code 5 | A permanent delivery halt (for example a bad key or rejected events). Read `soc-collector status`, fix the cause, restart. Nothing unconfirmed was lost |
| Collector rejects its configuration | An `api_key` entry in the TOML file is refused; use `SOC_COLLECTOR_API_KEY` or a key file. Plain `http://` to a non-loopback host needs `allow_insecure_http = true`; `timestamp_timezone` has no default for `auth` and `nginx_error` sources; local events need `host_ip` |

MongoDB memory: the running stack is small (about 130-140 MB for Mongo at rest on the Day 29 lab; no memory limits are set in Compose). Memory exhaustion was reproduced only by the test suite, which creates a database per test; see [KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md) (MongoDB memory behaviour) for the cause and the recommended sizing.

Through the nginx entry point only `/health` and `/api/v1/*` reach the backend. `/api/v1/ready` returns 404 and `/docs` and `/openapi.json` return the SPA page, not Swagger; use the backend directly (development) for those.
