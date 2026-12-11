# SOC-Lite Backend

FastAPI modular monolith (see [ADR-0001](../docs/adr/0001-modular-monolith.md) and
[architecture](../docs/architecture.md)). **Day 5 scope:** MongoDB integration, authentication
(JWT), role-based access control, a basic audit trail, API-key log ingestion and event
search. Detection, alerting, parsing and response arrive in later milestones
([roadmap](../docs/roadmap.md)); design decisions are in
[ADR-0008](../docs/adr/0008-day5-backend-core-decisions.md).

Stack: Python 3.12+, FastAPI, Uvicorn, Pydantic v2, pydantic-settings, structlog, PyMongo (async),
PyJWT, pwdlib (Argon2id), managed with
[uv](https://docs.astral.sh/uv/). Quality tools: pytest, Ruff, MyPy (strict).

## Quick start

```bash
cd backend
uv sync                                   # create .venv and install locked deps
cp ../.env.example ../.env                # optional; defaults work for local dev
uv run uvicorn app.main:app_factory --factory --reload
```

Then open <http://localhost:8000/health> (and `/docs` in non-production environments).

## Quality checks

```bash
uv run pytest --cov            # tests + coverage
uv run ruff check .            # lint
uv run ruff format --check .   # formatting (drop --check to apply)
uv run mypy                    # strict type checking
```

## Layout

```
backend/
├── app/
│   ├── main.py             # create_app() factory: settings, logging, CORS, errors, routers
│   ├── cli.py              # python -m app.cli create-admin | reset-admin-password | detect
│   ├── db/                 # AsyncMongoClient factory, index bootstrap, get_database
│   ├── core/
│   │   ├── config.py       # Settings (pydantic-settings, SOC_* env vars)
│   │   ├── security.py     # Argon2id, password policy, JWT
│   │   ├── body_limit.py   # request-size limits (413)
│   │   ├── logging.py      # structlog + stdlib integration, redaction
│   │   ├── request_id.py   # X-Request-ID handling + access-log middleware
│   │   ├── errors.py       # domain errors + RFC 7807 handlers
│   │   └── deps.py         # shared FastAPI dependencies
│   ├── common/             # rate limiter, cursor pagination, ObjectId parsing
│   └── modules/
│       ├── health/         # liveness + readiness
│       ├── users/          # user model, admin management
│       ├── auth/           # login, /auth/me, get_current_user, require_role
│       ├── api_keys/       # machine ingestion credentials
│       ├── audit/          # append-only audit trail
│       ├── events/         # event model, storage, search
│       └── ingestion/      # POST /ingest/events
└── tests/
    ├── unit/               # no app/server needed
    └── integration/        # full ASGI app via httpx TestClient
```

New feature modules follow the layering in
[architecture §2.2](../docs/architecture.md#22-module-layering): `router.py`, `service.py`,
`repository.py`, `schemas.py`, `deps.py`. Routers contain no business logic.

## Configuration

All settings are environment variables prefixed `SOC_` (read from the process environment, then
`.env` in `backend/` or the repo root). `../.env.example` documents each one with placeholders.

| Variable | Default | Notes |
|---|---|---|
| `SOC_ENVIRONMENT` | `development` | `development` \| `test` \| `production` |
| `SOC_DEBUG` | `false` | Must be `false` in production |
| `SOC_LOG_LEVEL` | `INFO` | `DEBUG`…`CRITICAL` |
| `SOC_LOG_JSON` | `true` | `false` for human-friendly console output |
| `SOC_API_V1_PREFIX` | `/api/v1` | |
| `SOC_CORS_ALLOWED_ORIGINS` | `http://localhost:5173` | Comma-separated exact origins; `*` is rejected; `https` required in production |
| `SOC_CORS_MAX_AGE_SECONDS` | `600` | Preflight cache |
| `SOC_MONGODB_URI` | unset | App-user connection string (secret). Unset in dev/test = no database; **required with credentials in production** |
| `SOC_MONGODB_USERNAME` / `SOC_MONGODB_PASSWORD` | unset | Optional credentials passed to the driver separately from the URI (no percent-encoding needed; set together). Compose uses these |
| `SOC_MONGODB_DB` | `soclite` | Database name |
| `SOC_MONGODB_TIMEOUT_MS` | `3000` | Server selection / connect timeout |
| `SOC_JWT_SECRET` | unset | HS256 key, min 32 chars. Dev/test generate an ephemeral key; **production refuses to start without a strong one** |
| `SOC_JWT_ISSUER` / `SOC_JWT_AUDIENCE` | `soc-lite` / `soc-lite-api` | Validated on every token |
| `SOC_ACCESS_TOKEN_TTL_MINUTES` | `15` | 1 to 60 |
| `SOC_TRUSTED_PROXIES` | empty | CIDRs whose `X-Forwarded-For` is trusted for client IPs (rate limits, audit); Compose sets private ranges |
| `SOC_LOGIN_RATE_LIMIT_PER_MINUTE` | `10` | Per client IP |
| `SOC_LOGIN_MAX_FAILURES` / `SOC_LOGIN_LOCKOUT_MINUTES` | `5` / `15` | Account lockout |
| `SOC_INGEST_MAX_BODY_BYTES` | `1048576` | Ingest request body cap (413) |
| `SOC_INGEST_MAX_BATCH_SIZE` | `500` | Events per request (413) |
| `SOC_INGEST_RATE_LIMIT_PER_MINUTE` | `600` | Events per API key per minute (429); must be ≥ the batch size |
| `SOC_EVENT_RETENTION_DAYS` | `30` | TTL on `events.ingested_at`; `0` disables |
| `SOC_DETECTION_INTERVAL_SECONDS` | `0` | Run detection every N seconds inside the API process; `0` = off (Compose sets 60) |
| `SOC_DETECTION_LOOKBACK_SLACK_SECONDS` | `900` | Extra history re-evaluated beyond each rule's window (tolerates gaps/late events; alerts are deduplicated) |
| `SOC_DETECTION_MAX_EVENTS_PER_SCAN` | `100000` | Cap on events loaded per scan (newest kept); truncation is logged and reported |
| `SOC_DETECTION_SLOW_MAX_EVENTS` | `200000` | Cap on authentication events loaded for the long-horizon rules (max 500000). A truncated scan is **not evaluated**: those rules are listed in the run summary as skipped |
| `SOC_DETECTION_LATE_MAX_AGE_SECONDS` | `86400` | Late arrivals: events stored recently but stamped up to this long ago are still evaluated (event-time windows unchanged); `0` = off |
| `SOC_DETECTION_LATE_INGEST_WINDOW_SECONDS` | `3600` | How recently an event must have been stored to count as a late arrival; keep it above the run interval plus slack |

Invalid configuration fails fast at startup. Secrets (`SOC_MONGODB_URI`, `SOC_JWT_SECRET`) never have
committed defaults and are masked in settings output ([security §9](../docs/security.md#9-secrets-management)).

## Endpoints

Full endpoint reference: [api-reference.md](../docs/api-reference.md) (conventions: [api.md](../docs/api.md)) (live OpenAPI at `/docs` outside production).

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/health`, `/api/v1/health` | public | Liveness |
| GET | `/ready` | public | Readiness; `503` when any registered check (MongoDB) fails |
| POST | `/api/v1/auth/login` | public, rate-limited | Username/password to a 15-minute access token |
| GET | `/api/v1/auth/me` | any user | Current profile |
| GET, POST | `/api/v1/users` | admin | List / create users (no public registration) |
| GET, PATCH | `/api/v1/users/{id}` | admin | Read / change role, active flag, password |
| GET, POST | `/api/v1/api-keys` | admin | List / create ingestion keys (value shown once) |
| DELETE | `/api/v1/api-keys/{id}` | admin | Revoke a key |
| POST | `/api/v1/ingest/events` | `X-API-Key` (`ingest:write`) | Batch event ingestion |
| GET | `/api/v1/events`, `/events/{id}` | viewer+ | Search (filters, cursor pagination) / detail |
| GET | `/api/v1/rules`, `/rules/{key}` | viewer+ | Detection rules, effective params, ATT&CK mapping |
| PATCH | `/api/v1/rules/{key}` | admin | Enable/disable or tune a rule (validated, audited) |
| GET | `/api/v1/alerts`, `/alerts/{id}` | viewer+ | Alerts (filters, cursor pagination) / detail with evidence events |
| POST | `/api/v1/detection/run` | admin | Evaluate all enabled rules now; records alerts only |

`/ready` runs checks registered in `app.state.readiness_checks`; the MongoDB ping registers itself
at startup when `SOC_MONGODB_URI` is set. Check exceptions are logged, never returned to clients.

Every non-public route must require authentication: a test walks the OpenAPI document and fails if
an anonymous request to any other route does not get `401`.

## Operations

```bash
# First administrator (interactive password prompt; refuses if an active admin exists)
uv run python -m app.cli create-admin --username alice --email alice@example.com
# in Docker:
docker compose exec backend python -m app.cli create-admin --username alice --email alice@example.com

# Recover access: reset the password of an EXISTING, ACTIVE administrator by username.
# Prompts twice without echo; changes only the password (plus: revokes that user's issued
# tokens and clears any lockout). Refuses unknown, non-admin or deactivated accounts, never
# creates users, and records a `system.admin_password_recovery` audit event (username only,
# never the password or hash).
uv run python -m app.cli reset-admin-password --username alice
docker compose exec backend python -m app.cli reset-admin-password --username alice

# Run all enabled detection rules once (records alerts only; safe to repeat). Always prints the
# full run summary as JSON on stdout. Exit codes: 0 = clean run; 1 = the run had rule or
# detection errors (alerts that were created are kept; fix the cause and run it again, which
# creates only what is missing), or the database/configuration was unavailable (no summary).
uv run python -m app.cli detect

# One ML scoring pass (advisory alerts only). Always prints the run summary as JSON. Exit 0 =
# status ok / no_model / disabled with no persistence errors; exit 1 = status error, model_error
# or timeout, or persist_errors > 0, or the database/configuration was unavailable.
uv run python -m app.cli ml-score
```

## Integration tests (real MongoDB)

Mongo-backed tests are marked `mongo` and are skipped unless `TEST_MONGODB_URI` is set (in CI they
are required). Start a throwaway, loopback-only, auth-less, in-memory MongoDB:

```bash
../scripts/test-mongo.sh up          # prints: export TEST_MONGODB_URI=mongodb://127.0.0.1:27018
export TEST_MONGODB_URI=mongodb://127.0.0.1:27018
uv run pytest --cov
../scripts/test-mongo.sh down
```

Each test uses its own randomly named database and drops it afterwards. Never point
`TEST_MONGODB_URI` at a database holding real data.

## Error handling

All errors are RFC 7807 `application/problem+json` (shape in [api.md](../docs/api.md)):

```json
{
  "type": "https://soc-lite.local/problems/not-found",
  "title": "Resource not found",
  "status": 404,
  "detail": "alert 42 does not exist",
  "instance": "/api/v1/alerts/42",
  "request_id": "9f1c…"
}
```

- Services raise `NotFoundError`, `ConflictError`, `PermissionDeniedError` or
  `ValidationFailedError` (`app/core/errors.py`); a central handler maps them to HTTP.
- Request validation errors return only `loc` + `msg` per error; submitted values are never echoed.
- Unexpected exceptions return a generic 500 and are logged server-side with the request ID. No
  stack traces or internals reach clients.

## Logging and request IDs

- structlog JSON lines to stdout (console renderer when `SOC_LOG_JSON=false`); uvicorn's own
  loggers share the same pipeline.
- Every request gets an `X-Request-ID`: a client-supplied value is echoed only if it matches
  `[A-Za-z0-9._-]{1,64}`, otherwise a new one is generated. It is bound to all log lines of the
  request, returned in the response header and included in error bodies.
- One `request.completed` access log line per request (method, path, status, duration).
- Values under keys containing `password`, `secret`, `token`, `authorization`, `api_key` or
  `cookie` are redacted. The JSON renderer escapes control characters, so attacker-controlled
  text cannot forge log lines.

## CORS

Only the origins in `SOC_CORS_ALLOWED_ORIGINS` are allowed (credentials are permitted only for
them; never `*`). Methods and headers are explicit allow-lists
(`Authorization`, `Content-Type`, `X-Request-ID`); `X-Request-ID` is exposed to browsers.
