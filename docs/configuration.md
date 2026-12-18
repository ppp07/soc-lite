# Configuration reference

Every setting the platform reads, with its default and validation as they exist in the code. No value
below is a secret; secrets are only ever named. Sources of truth:

| Component | Source of truth |
|---|---|
| Backend | `backend/app/core/config.py` (class `Settings`, prefix `SOC_`) |
| Docker Compose | `docker-compose.yml` and `.env.example` |
| Collector | `collector/src/soc_collector/config.py`, `collector/config.example.toml`, `collector/src/soc_collector/secrets.py` |
| Frontend | `frontend/src/api/config.ts`, `frontend/vite.config.ts`, `frontend/Dockerfile`, `frontend/.env.example` |

Setup steps are in [setup.md](setup.md); how the pieces fit together is in [architecture.md](architecture.md).

## 1. How the backend reads settings

- Every backend setting is an environment variable named `SOC_<FIELD>` (upper case). Values come from the
  process environment, then from a `.env` file: the loader tries `.env` and `../.env` relative to the
  working directory, so running from `backend/` picks up the repository-root `.env`. Unknown variables in
  the file are ignored (`extra="ignore"`).
- Settings are validated once at startup and cached. An invalid value stops the process with a validation
  error; nothing is silently coerced to a default.
- **Docker Compose forwards only the variables it lists** (section 4). Any other `SOC_*` setting in `.env`
  does not reach the backend container; set it with a git-ignored `docker-compose.override.yml`
  (`services.backend.environment`).
- `.env.example` is a template with placeholders. Copy it to `.env` (git-ignored).

## 2. Backend settings (`SOC_*`)

"Required" means the process refuses to start (or the feature cannot work) without it. Defaults are the
code defaults; Compose may set a different one (column "Compose" in section 4).

### 2.1 Application and logging

| Name | Purpose | Required | Default | Notes / validation |
|---|---|---|---|---|
| `SOC_APP_NAME` | Application title (OpenAPI title, health response, startup log) | no | `SOC-Lite` | |
| `SOC_ENVIRONMENT` | Runtime mode | no | `development` | `development`, `test` or `production`. See section 5 |
| `SOC_DEBUG` | FastAPI debug mode | no | `false` | Must be `false` in production |
| `SOC_API_V1_PREFIX` | URL prefix of the versioned API | no | `/api/v1` | Must start with `/` and must not end with `/`. The frontend image and the nginx proxy assume `/api/v1`; changing it needs a matching `VITE_API_BASE_URL` and nginx change |
| `SOC_LOG_LEVEL` | Log verbosity | no | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` |
| `SOC_LOG_JSON` | JSON log lines (true) or human-friendly console output (false) | no | `true` | `.env.example` now also sets `true` (Day 29; it was `false`); set `false` for console output |

### 2.2 CORS, client address and cookies

| Name | Purpose | Required | Default | Notes / validation |
|---|---|---|---|---|
| `SOC_CORS_ALLOWED_ORIGINS` | Browser origins allowed to call the API | no | `["http://localhost:5173"]` | Comma-separated. Each entry must be `scheme://host[:port]` with no path, query or credentials; `*` is rejected; normalised to lower case without a trailing slash. In production every origin must be `https`. **The same list is the allow-list for the cookie endpoints** (`/auth/refresh`, `/auth/logout` return 403 when the request `Origin` is not listed), so the origin the browser really uses must be listed, for example `http://localhost:8080` for the Compose stack (the Compose default now derives this from `FRONTEND_PORT`) |
| `SOC_CORS_MAX_AGE_SECONDS` | Preflight cache lifetime | no | `600` | 0 to 86400 |
| `SOC_TRUSTED_PROXIES` | Proxies whose `X-Forwarded-For` is believed | no | empty (never trust) | Comma-separated CIDRs. When the direct peer is inside one of them, the **last** `X-Forwarded-For` entry is used as the client address (rate limits, audit). Without it every client behind nginx looks like the proxy. A TLS terminator or CDN in front of nginx needs extra nginx configuration too: see [security.md](security.md#client-address-trusted-proxies-and-rate-limiting) |
| `SOC_REFRESH_COOKIE_SECURE` | `Secure` flag of the `soc_refresh` cookie | no | unset (automatic) | Unset: `Secure` in production, off elsewhere. `false` in production is rejected at startup. The cookie is always `HttpOnly`, `SameSite=Strict`, with path `<api prefix>/auth` |

### 2.3 MongoDB

| Name | Purpose | Required | Default | Notes / validation |
|---|---|---|---|---|
| `SOC_MONGODB_URI` | Connection string for the application user (secret) | yes in production; Compose sets it | unset | Unset in development or test: the API starts without a database and logs `db.not_configured`; endpoints that need the database answer 503 ("The database is not configured"). In production it must start with `mongodb://` or `mongodb+srv://` and carry credentials (`@` in the URI, or the username and password pair below). The root account must not be used |
| `SOC_MONGODB_USERNAME` | Database user, passed to the driver separately from the URI | no | unset | Must be set together with `SOC_MONGODB_PASSWORD` (startup error otherwise). Avoids percent-encoding the password |
| `SOC_MONGODB_PASSWORD` | Password for the user above (secret) | no | unset | See above |
| `SOC_MONGODB_DB` | Database name | no | `soclite` | Pattern `^[A-Za-z0-9_-]{1,63}$` |
| `SOC_MONGODB_TIMEOUT_MS` | Server selection and connect timeout | no | `3000` | 100 to 60000 |

### 2.4 Authentication and sessions

| Name | Purpose | Required | Default | Notes / validation |
|---|---|---|---|---|
| `SOC_JWT_SECRET` | HMAC (HS256) key that signs access tokens (secret) | yes in production and in Compose | unset | At least 32 characters when set (any environment). Unset in development or test: a random per-process key is generated, so tokens die on restart. Production also rejects a value starting with `change` (case-insensitive). Rotating it invalidates all issued access tokens |
| `SOC_JWT_ISSUER` | Token `iss` claim | no | `soc-lite` | |
| `SOC_JWT_AUDIENCE` | Token `aud` claim | no | `soc-lite-api` | |
| `SOC_ACCESS_TOKEN_TTL_MINUTES` | Access-token lifetime | no | `15` | 1 to 60 |
| `SOC_REFRESH_IDLE_HOURS` | Refresh-token idle expiry (slides on each rotation) | no | `8` | 1 to 72 |
| `SOC_REFRESH_ABSOLUTE_DAYS` | Hard limit from the login that started the token family | no | `30` | 1 to 90 |
| `SOC_REFRESH_REUSE_GRACE_SECONDS` | Window in which a second use of an already-rotated token is a concurrent request (409, no revocation) rather than theft | no | `10` | 0 to 60 |
| `SOC_REFRESH_RATE_LIMIT_PER_MINUTE` | Refresh attempts per client IP per minute | no | `30` | At least 1 |
| `SOC_LOGIN_RATE_LIMIT_PER_MINUTE` | Login attempts per client IP per minute (429 with `Retry-After`) | no | `10` | At least 1 |
| `SOC_LOGIN_MAX_FAILURES` | Wrong passwords that lock an account | no | `5` | At least 1 |
| `SOC_LOGIN_LOCKOUT_MINUTES` | Lock duration | no | `15` | At least 1 |

Fixed (not configurable): failed API-key attempts are limited to 20 per minute per client IP
(`APIKEY_FAILURES_PER_MINUTE` in `app/main.py`); non-ingest request bodies are capped at 65,536 bytes
(`DEFAULT_MAX_BODY_BYTES`). Rate limiters are in memory in one process: they reset on restart and are not
shared between workers.

### 2.5 Ingestion and retention

| Name | Purpose | Required | Default | Notes / validation |
|---|---|---|---|---|
| `SOC_INGEST_MAX_BODY_BYTES` | Body cap for `POST /ingest/events` (413) | no | `1048576` | 1024 to 10485760 |
| `SOC_INGEST_MAX_BATCH_SIZE` | Events per request (413 above) | no | `500` | 1 to 5000. The collector's own batch size is capped at 500 |
| `SOC_INGEST_RATE_LIMIT_PER_MINUTE` | Events per API key per minute (429 with `Retry-After`) | no | `600` | At least 1, and must be greater than or equal to `SOC_INGEST_MAX_BATCH_SIZE` (startup error otherwise) |
| `SOC_EVENT_RETENTION_DAYS` | TTL on `events.ingested_at` | no | `30` | 0 disables the TTL index (it is dropped on the next index sync); changing the value updates the existing index at startup |

### 2.6 Detection

| Name | Purpose | Required | Default | Notes / validation |
|---|---|---|---|---|
| `SOC_DETECTION_INTERVAL_SECONDS` | Seconds between automatic runs inside the API process | no | `0` (off) | 0 to 86400. With 0, run on demand (`POST /detection/run`) or with `python -m app.cli detect`. Compose sets `60` |
| `SOC_DETECTION_LOOKBACK_SLACK_SECONDS` | Extra history evaluated beyond each rule's window | no | `900` | 0 to 86400. Re-evaluating old events is harmless: alerts are de-duplicated |
| `SOC_DETECTION_MAX_EVENTS_PER_SCAN` | Cap on events loaded per scan (newest kept; truncation is logged and reported) | no | `100000` | 1000 to 1000000 |
| `SOC_DETECTION_SLOW_MAX_EVENTS` | Cap on authentication events loaded for the long-horizon rules | no | `200000` | 10000 to 500000. A scan that hits it is **not evaluated**; the rules are reported as skipped in the run summary |
| `SOC_DETECTION_LATE_MAX_AGE_SECONDS` | Late arrivals: events stored recently but stamped up to this long ago are still evaluated | no | `86400` | 0 to 604800; 0 disables |
| `SOC_DETECTION_LATE_INGEST_WINDOW_SECONDS` | How recently an event must have been stored to count as a late arrival | no | `3600` | 60 to 86400. Keep it at least the run interval plus slack, or a late batch can fall between runs |

Per-rule thresholds are not environment variables: they are stored per rule (`detection_rules`) and edited
through the rules API or the Rules page. See [detection-rules.md](detection-rules.md).

### 2.7 Incident correlation

| Name | Purpose | Required | Default | Notes / validation |
|---|---|---|---|---|
| `SOC_INCIDENT_CORRELATION_ENABLED` | Group related alerts into incidents after each scheduled detection run | no | `false` | Compose sets `true`. On-demand grouping (`POST /incidents/correlate`, `python -m app.cli correlate`) works regardless |
| `SOC_INCIDENT_CORRELATION_WINDOW_SECONDS` | Alerts are related only if they share an entity and their time ranges are at most this far apart | no | `3600` | 60 to 86400 |
| `SOC_INCIDENT_CORRELATION_LOOKBACK_SECONDS` | How far back unlinked alerts are considered each run | no | `86400` | 3600 to 604800 |
| `SOC_INCIDENT_MIN_SEVERITY` | Alerts below this (and the weak rules) can join an incident but never start one | no | `medium` | `info`, `low`, `medium`, `high`, `critical` |
| `SOC_INCIDENT_SOLO_MIN_SEVERITY` | A single alert at or above this starts an incident by itself | no | `high` | same values |
| `SOC_INCIDENT_MIN_ALERTS` | Related qualifying alerts needed otherwise | no | `2` | 1 to 20 |
| `SOC_INCIDENT_REOPEN_WINDOW_SECONDS` | A matching alert reopens a resolved incident within this long after resolution | no | `86400` | 0 to 2592000; 0 means a new incident is made instead. Closed incidents are never touched |
| `SOC_INCIDENT_MAX_ALERTS_PER_RUN` | Bound on alerts handled per run | no | `2000` | 100 to 20000 |

See [alerts-and-incidents.md](alerts-and-incidents.md) for the grouping rules.

### 2.8 Simulated response

No setting enables a real action; the playbook engine has no such code path.

| Name | Purpose | Required | Default | Notes / validation |
|---|---|---|---|---|
| `SOC_RESPONSE_ALLOW_SELF_APPROVAL` | Whether the requester of a simulated run may approve it | no | `false` | `true` is for a single-administrator deployment; self-approvals are recorded in the audit trail |
| `SOC_RESPONSE_STALE_AFTER_SECONDS` | A run whose heartbeat is older than this is treated as interrupted and closed out (at startup or by `python -m app.cli response-recover`) | no | `300` | 30 to 86400 |
| `SOC_RESPONSE_MAX_ACTIVE_EXECUTIONS` | Cap on concurrently active runs | no | `200` | 1 to 10000 |

### 2.9 Real-time stream (SSE)

| Name | Purpose | Required | Default | Notes / validation |
|---|---|---|---|---|
| `SOC_SSE_HEARTBEAT_SECONDS` | Keep-alive interval, also how often the server re-checks the user | no | `20` | 1 to 120 |
| `SOC_SSE_MAX_SUBSCRIBERS` | Concurrent stream connections | no | `200` | 1 to 10000 |
| `SOC_SSE_MAX_PER_USER` | Concurrent stream connections per user | no | `5` | 1 to 50 |

### 2.10 GeoIP

| Name | Purpose | Required | Default | Notes / validation |
|---|---|---|---|---|
| `SOC_GEOIP_DB_PATH` | Path to a local MaxMind-format (MMDB) city or country database | no | unset | Empty or whitespace counts as unset. Without it the geo rules (`auth.new_country_login`, `auth.impossible_travel`) report themselves skipped. You supply the file; nothing is downloaded and addresses are never sent out. In Compose the file must be mounted (commented example in `docker-compose.yml`) and the path given as the in-container path |

### 2.11 ML anomaly detection (advisory)

| Name | Purpose | Required | Default | Notes / validation |
|---|---|---|---|---|
| `SOC_ML_ENABLED` | Master switch for scoring | no | `false` | Compose passes `false` unless overridden |
| `SOC_ML_INTERVAL_SECONDS` | Seconds between automatic scoring runs in the API process | no | `0` (no automatic runs) | 0 to 86400. The scheduler starts only when `SOC_ML_ENABLED=true` and this is above 0 |
| `SOC_ML_MODEL_DIR` | Directory holding model artifacts | no | `var/ml-models` | Written only by `python -m app.cli ml-train`; must be owner-only (0700) and not group- or world-writable. Compose sets `/var/lib/soc-lite/models` on the `ml-models` volume |
| `SOC_ML_WINDOW_SECONDS` | Feature window per entity | no | `900` | 60 to 3600 |
| `SOC_ML_LOOKBACK_SECONDS` | History scored per run | no | `3600` | 300 to 86400 |
| `SOC_ML_MIN_EVENTS_PER_WINDOW` | Windows with fewer events are not scored | no | `5` | 1 to 10000 |
| `SOC_ML_MAX_EVENTS_PER_SCAN` | Event cap per run | no | `100000` | 1000 to 1000000 |
| `SOC_ML_MAX_WINDOWS_PER_RUN` | Window cap per run | no | `5000` | 10 to 100000 |
| `SOC_ML_MAX_ALERTS_PER_RUN` | Alert cap per run | no | `25` | 1 to 500 |
| `SOC_ML_INFERENCE_TIMEOUT_SECONDS` | Timeout for the scoring step | no | `30` | 1 to 600 |
| `SOC_ML_MIN_TRAINING_WINDOWS` | Training refuses to run on fewer windows | no | `300` | 50 to 1000000 |

See [ml-anomaly-detection.md](ml-anomaly-detection.md).

## 3. Collector settings

The collector is a separate, standard-library-only process (`soc-collector`). It reads a TOML file given
with `--config` and the API key from the environment. Unknown keys are errors, and any doubt is a
configuration error (fail closed). Detail on behaviour is in [collectors.md](collectors.md).

### 3.1 Environment variables

| Name | Purpose | Required | Default | Notes |
|---|---|---|---|---|
| `SOC_COLLECTOR_API_KEY` | The ingestion API key (secret) | one of the two key sources | none | Must not be combined with a key file (error) |
| `SOC_COLLECTOR_API_KEY_FILE` | Path to a key file (mode 0600, owned by the collector user) | one of the two key sources | none | Overrides `server.api_key_file`. An `api_key` entry in the TOML file is rejected |

### 3.2 TOML file

| Key | Purpose | Required | Default | Validation |
|---|---|---|---|---|
| `[server] url` | SOC-Lite base URL (the collector appends `/api/v1/ingest/events`) | yes | none | `http` or `https`, host required, no credentials, query or fragment. Plain `http` to a non-loopback host is rejected unless `allow_insecure_http = true` |
| `[server] api_key_file` | Key file path (alternative to the environment) | see 3.1 | none | non-empty string |
| `[server] allow_insecure_http` | Permit plain http to non-loopback hosts | no | `false` | boolean; isolated networks only |
| `[server] timeout_seconds` | HTTP timeout | no | `10` | 1 to 120 |
| `[collector] state_dir` | Directory for checkpoints and status | yes | none | absolute path, no `..` |
| `[collector] host_ip` | Address attributed to local events (sudo, local PAM) | no | none | valid IP, not unspecified, multicast or loopback. Without it local events are counted as unpublishable and not sent |
| `[options] sudo_log_args` | Keep sudo command arguments | no | `false` | boolean |
| `[options] include_raw` | Send the original line | no | `false` | boolean |
| `[options] batch_size` | Events per request | no | `100` | whole number, 1 to 500 |
| `[options] flush_interval_seconds` | Idle poll interval of `run` | no | `2.0` | 0.1 to 60 |
| `[options] from_start` | Backfill existing content on first run | no | `false` | boolean |
| `[options] emit_preauth_close` | Also send "connection closed before auth" events | no | `false` | boolean |
| `[retry] max_attempts` | Consecutive failures before "stalled" (or halt, if uncertain) | no | `6` | whole number, 1 to 50 |
| `[retry] base_delay_seconds` | First backoff delay | no | `1` | 0.05 to 300; must not exceed `max_delay_seconds` |
| `[retry] max_delay_seconds` | Backoff ceiling | no | `60` | 1 to 3600 |
| `[retry] jitter` | Randomisation of delays | no | `0.5` | 0 to 1 |
| `[retry] max_retry_after_seconds` | Upper bound on honouring a server `Retry-After` | no | `300` | 1 to 3600 |
| `[[sources]] path` | Log file to follow | yes (at least one source, at most 32) | none | absolute path, no `..`, each path once |
| `[[sources]] kind` | Parser | no | `auth` | `auth`, `nginx_access`, `nginx_error` |
| `[[sources]] timestamp_timezone` | Zone for legacy timestamps without one | yes for `auth` and `nginx_error`; forbidden for `nginx_access` | none | IANA zone name, or `UTC` |
| `[[sources]] log_format` | nginx access format | no | `combined` | only for `nginx_access`: `combined`, `common` or a template of supported variables |
| `[web] emit` | Which nginx access lines are sent | no | `errors` | `errors` or `all` |
| `[web] error_min_level` | Lowest nginx error-log level sent | no | `warn` | one of the parser's levels |
| `[web] include_query` | Keep the (redacted) query string | no | `true` | boolean |
| `[web] auth_paths` | Paths whose failures feed the `auth.*` rules | no | none | at most 64 entries; each starts with `/`, at most 256 printable characters, no spaces, `*` only as the last character, no `?` |
| `[web] auth_failure_statuses` | Statuses counted as failures on those paths | no | `[401, 403]` | non-empty list of integers 400 to 599 |

The events a collector sends are accepted only if the SOC-Lite source's `allowed_apps` lists the
collector's `source_app` values (for example `sshd`, `nginx`), when that list is not empty.

## 4. Docker Compose variables

Read by `docker compose` from the shell or from `.env` next to `docker-compose.yml`. A `:?` in the file means
Compose stops with the given message when the variable is empty or unset.

| Name | Purpose | Required | Default | Passed to |
|---|---|---|---|---|
| `MONGO_INITDB_ROOT_USERNAME` | MongoDB root user, created on first start of an empty volume; administration only | yes | `socroot` in `.env.example`; none in Compose | `mongo` |
| `MONGO_INITDB_ROOT_PASSWORD` | Root password (secret) | yes | none | `mongo` |
| `MONGO_APP_USERNAME` | Least-privilege application user (`readWrite` on one database) | yes | `socapp` in `.env.example`; none in Compose | `mongo` (init script), and as `SOC_MONGODB_USERNAME` to `backend` |
| `MONGO_APP_PASSWORD` | Application user password (secret) | yes | none | `mongo` (init script), and as `SOC_MONGODB_PASSWORD` to `backend` |
| `MONGO_APP_DB` | Application database name | no | `soclite` | `mongo`; and `SOC_MONGODB_DB` plus the database in `SOC_MONGODB_URI` for `backend` |
| `SOC_JWT_SECRET` | Token signing key (secret) | yes | none | `backend` |
| `FRONTEND_PORT` | Host port of the web UI, published on `127.0.0.1` only | no | `8080` | `frontend` (port mapping) |

Backend variables forwarded by Compose, with the default Compose applies when the variable is unset:

| Variable | Compose default |
|---|---|
| `SOC_APP_NAME` | `SOC-Lite` |
| `SOC_ENVIRONMENT` | `development` |
| `SOC_DEBUG` | `false` |
| `SOC_LOG_LEVEL` | `INFO` |
| `SOC_LOG_JSON` | `true` |
| `SOC_CORS_ALLOWED_ORIGINS` | `http://localhost:${FRONTEND_PORT:-8080},http://127.0.0.1:${FRONTEND_PORT:-8080}` (Day 29; was the Vite origin, which broke session renewal) |
| `SOC_TRUSTED_PROXIES` | `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` |
| `SOC_DETECTION_INTERVAL_SECONDS` | `60` |
| `SOC_INCIDENT_CORRELATION_ENABLED` | `true` |
| `SOC_RESPONSE_ALLOW_SELF_APPROVAL` | `false` |
| `SOC_GEOIP_DB_PATH` | empty |
| `SOC_ML_ENABLED` | `false` |
| `SOC_ML_INTERVAL_SECONDS` | `0` |

Fixed by Compose and not overridable through `.env`: `SOC_MONGODB_URI`
(`mongodb://mongo:27017/<MONGO_APP_DB>?authSource=<MONGO_APP_DB>`; credentials travel in the separate
variables) and `SOC_ML_MODEL_DIR=/var/lib/soc-lite/models`.

Every other `SOC_*` setting in section 2 (rate limits, retention, detection tuning, correlation tuning,
SSE limits and so on) keeps its code default in Compose unless you add it to the backend `environment`
through an override file.

## 5. Development versus production behaviour

| Aspect | `development` / `test` | `production` |
|---|---|---|
| Startup validation | Permissive | `SOC_DEBUG` must be `false`; `SOC_MONGODB_URI` must be a `mongodb://` or `mongodb+srv://` URI with credentials (in the URI, or via `SOC_MONGODB_USERNAME` and `SOC_MONGODB_PASSWORD`); `SOC_JWT_SECRET` must be at least 32 characters and must not start with `change`; `SOC_REFRESH_COOKIE_SECURE=false` is rejected; every CORS origin must be `https`. Violations stop the process |
| Database | May start with no `SOC_MONGODB_URI` | A failed first connection at startup aborts the process; in other environments it is logged (`db.startup_failed`) and the API keeps starting, creating indexes when the database first answers |
| JWT secret | Ephemeral random key if unset | Required |
| Refresh cookie `Secure` | Off unless `SOC_REFRESH_COOKIE_SECURE=true` | Always on |
| Interactive API docs | `/docs` and `/openapi.json` served | Disabled (`docs_url` and `openapi_url` are `None`); ReDoc is never served |

Production mode is meant for a TLS-terminated deployment. The Compose stack as shipped serves plain HTTP on
`127.0.0.1`, so it is run with `SOC_ENVIRONMENT=development` (the production checks would reject its http
origin and the browser would not return a `Secure` cookie over http).

## 6. Frontend build-time configuration

| Name | Purpose | Required | Default | Applies to | Notes |
|---|---|---|---|---|---|
| `VITE_API_BASE_URL` | Base URL of the REST API | no | `/api/v1` | Vite build and dev server; Docker build argument | Must be a path starting with `/` or an `http(s)://` URL; trailing slashes are stripped; anything else throws at start-up. The value is embedded in the public bundle, so never put a secret in a `VITE_*` variable. The frontend Dockerfile exposes it as `ARG VITE_API_BASE_URL=/api/v1`; Compose does not pass a build argument, so the default is used |
| `VITE_DEV_PROXY_TARGET` | Where the Vite dev server proxies `/api` and `/health` | no | `http://localhost:8000` | `npm run dev` only | Read in `vite.config.ts` from the process environment |

The Vite dev server binds `localhost:5173` with `strictPort`; that origin must match
`SOC_CORS_ALLOWED_ORIGINS` for browser sign-in renewal to work. The nginx configuration in the production
image has no environment variables: it proxies to the fixed host name `backend` on port 8000 and listens on
8080 inside the container.
