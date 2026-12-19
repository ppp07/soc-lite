# Developer Guide

> Status: backend (MongoDB, auth, RBAC, ingestion, detection, alerts, incidents with auto-grouping, ML, simulated response playbooks, offline GeoIP, SSE), frontend, the separate `collector/` package (Linux auth and nginx logs), Docker Compose and CI are available. Syslog and journald collection and the attack simulator are not built (see [roadmap.md](roadmap.md)). Step-by-step setup, the CLI and troubleshooting are in [setup.md](setup.md); every setting is in [configuration.md](configuration.md).

## Prerequisites

| Tool | Purpose |
|---|---|
| Git, GitHub CLI (`gh`) | version control, PRs |
| Docker + Docker Compose | MongoDB and full-stack runs |
| Python 3.12+ and [uv](https://docs.astral.sh/uv/) | backend |
| Node.js ≥ 22.22 + npm | frontend (`engines` in `frontend/package.json`) |

## Backend quick start

```bash
cd backend
uv sync                                                   # install locked dependencies
uv run uvicorn app.main:app_factory --factory --reload    # http://localhost:8000/health
uv run pytest --cov                                       # tests
uv run ruff check . && uv run ruff format --check .       # lint + format
uv run mypy                                               # strict type check
```

Mongo-backed integration tests are skipped unless `TEST_MONGODB_URI` is set (required in CI):

```bash
scripts/test-mongo.sh up                    # throwaway MongoDB, 127.0.0.1:27018 only, no volume
export TEST_MONGODB_URI=mongodb://127.0.0.1:27018
(cd backend && uv run pytest --cov)
scripts/test-mongo.sh down
```

Configuration is via `SOC_*` environment variables; copy `.env.example` to `.env` (git-ignored).
See [backend/README.md](../backend/README.md) for layout, configuration, error format and logging.

## Frontend quick start

```bash
cd frontend
npm ci                    # install locked dependencies
npm run dev               # http://localhost:5173 (Vite dev server)
npm run format:check      # Prettier (use `npm run format` to fix)
npm run lint              # ESLint (type-checked rules, a11y, hooks)
npm run typecheck         # strict TypeScript (tsc -b)
npm test                  # Vitest, single run (`npm run test:watch` to watch)
npm run test:coverage     # Vitest with v8 coverage
npm run build             # typecheck + production build into dist/
npm run preview           # serve the production build locally
```

- **Backend integration:** the dev server proxies `/api` and `/health` to
  `http://localhost:8000` (override with `VITE_DEV_PROXY_TARGET`). The dev server binds to
  `localhost:5173` only; that origin must match `SOC_CORS_ALLOWED_ORIGINS` in the backend.
  Start the backend first to see the live "System status" card; without it the card shows an
  error state and everything else keeps working.
- **Configuration:** `VITE_API_BASE_URL` (default `/api/v1`) is the only variable; see
  `frontend/.env.example`. `VITE_*` values are embedded in the public bundle: never put
  secrets in them.
- **Sample-data states (dev/test only):** append `?sample=slow|empty|error|flaky` to the
  dashboard URL to see loading, empty, error and retry states. Production builds ignore it.
- **Browser tests (Playwright).** Two projects, deliberately separate:
  - `npm run e2e` runs the **mocked** project: every `/api` call is answered by the test, no
    backend needed. It proves the UI (layouts, keyboard, focus, announcements, motion) and
    nothing about the real backend.
  - `npm run e2e:real` runs the **real-backend** project through `scripts/e2e-real-backend.sh`:
    the real FastAPI app on the throwaway MongoDB (`TEST_MONGODB_URI`, from
    `scripts/test-mongo.sh up`), disposable accounts with random per-run passwords (written to a
    0600 temp file, never printed, removed on exit), real cookies, real refresh-token revocation.
    The harness refuses a non-loopback MongoDB, never reads `.env`, never touches the Compose
    stack, and drops its own database on exit. Rate limiting and lockout stay on.
  - **Browser setup (once per machine, and again after a Playwright upgrade):**
    `cd frontend && npx playwright install chromium`. This downloads the Chromium build pinned by
    the locked `@playwright/test` (1.66.0 pins build 1259). On Linux add `--with-deps` to install
    the OS libraries (needs root; this is what CI does). `E2E_CHROMIUM_PATH` points the tests at
    a different Chromium instead, only as a local workaround: a different build can render
    differently, so CI never uses it. Test titles carry `[mocked API]` or `[real backend]` so
    results are never mixed up. Failed runs leave `frontend/playwright-report/` and
    `frontend/test-results/` (git-ignored; traces and screenshots, which may show typed
    placeholder text, never real credentials).
  - **CI** (`.github/workflows/ci.yml`) runs them in two jobs separate from the lint/unit job:
    `e2e-mocked` (no backend, no secrets) and `e2e-real` (the real app on a MongoDB service
    container that exists only for that job; the harness still refuses a non-loopback URI and uses
    random per-run passwords). Neither uses a repository secret. Retries are off on purpose, and
    a failure uploads the report as an artifact for 7 days.
- **Dev-console noise:** in `npm run dev` one `409` on `/auth/refresh` at page load is expected (React
  StrictMode mounts the session provider twice; the retry recovers). It does not occur in a production
  build. See limitation 24 in [KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md).
- **Production build:** `npm run build` emits static files to `frontend/dist/` (git-ignored).
  The Docker image serves it with nginx (see [Docker](#docker) below).

See [frontend.md](frontend.md) for the frontend architecture and its current limitations.

## Docker

The full stack (frontend, backend, MongoDB) runs with Docker Compose. Native `uv` / `npm`
development above is unchanged and needs no Docker.

```bash
cp .env.example .env              # git-ignored; set the blank secrets (see comments inside):
                                  # MONGO_INITDB_ROOT_PASSWORD  openssl rand -base64 24
                                  # MONGO_APP_PASSWORD          openssl rand -hex 24
                                  # SOC_JWT_SECRET              openssl rand -base64 48
docker compose up --build -d      # build and start; UI at http://localhost:8080
docker compose ps                 # all three services should become "healthy"
docker compose logs -f backend    # follow logs
docker compose down               # stop; data volume is kept
docker compose down -v            # stop AND delete the MongoDB volume
docker compose config -q          # validate the Compose file
```

- **Entry point:** `http://localhost:8080` (`FRONTEND_PORT` in `.env`). nginx serves the SPA
  and proxies `/api/` and `/health` to the backend, so `http://localhost:8080/api/v1/health`
  works. The backend and MongoDB have no published ports. To reach the backend directly for
  debugging, add a git-ignored `docker-compose.override.yml` with
  `services: { backend: { ports: ["127.0.0.1:8000:8000"] } }`.
- **Environment:** `.env.example` lists every variable. `MONGO_INITDB_ROOT_PASSWORD` has no
  default and Compose refuses to start without it (likewise `MONGO_APP_PASSWORD` and
  `SOC_JWT_SECRET`). Never commit `.env`. The backend receives the least-privilege app-user URI
  (`readWrite` on one database, passed as `SOC_MONGODB_USERNAME`/`SOC_MONGODB_PASSWORD`) and the JWT secret, never the MongoDB root credentials. `SOC_ENVIRONMENT` must stay `development` for plain-http local use
  (production mode requires https CORS origins).
- **Mongo credentials** apply only when the volume is first created. The app user is created
  by `docker/mongo/create-app-user.js` on first start. For a volume that already exists (e.g.
  created before Day 5) run `scripts/create-mongo-app-user.sh` once: it adds or updates the app
  user and never touches data. Changing the *root* password later needs a manual change or
  `docker compose down -v` (which deletes the data; only do that deliberately).
- **First administrator:** `docker compose exec backend python -m app.cli create-admin
  --username <name> --email <email>` (prompts for the password). There is no public
  registration. Then create further users and ingestion API keys through the API as that admin.
- **Security posture:** non-root containers, read-only root filesystems for backend and
  frontend, `cap_drop: ALL`, `no-new-privileges`, MongoDB on an internal network.

### Full-stack smoke test

`scripts/smoke-workflow.sh` drives the Day 7 workflow through the public nginx entrypoint
(ingest, detect, acknowledge, assign, note, create an incident from an alert, resolve, close,
and check the alert is untouched). It creates throwaway users, keys and events, so run it
against a disposable stack, never one with real data. Each run keeps its scratch files in a
private `mktemp -d` directory (removed on exit), so runs can overlap safely:

```bash
FRONTEND_PORT=18080 docker compose -p soclite-smoke up --build -d
docker compose -p soclite-smoke exec -T backend python -m app.cli create-admin \
  --username smokeadmin --email smokeadmin@example.com   # prompts for a password
SMOKE_URL=http://127.0.0.1:18080 SMOKE_ADMIN=smokeadmin SMOKE_PASSWORD='...' scripts/smoke-workflow.sh
docker compose -p soclite-smoke down -v                  # removes only the smoke project
```

### Troubleshooting

| Symptom | Fix |
|---|---|
| `required variable MONGO_INITDB_ROOT_PASSWORD` / `MONGO_APP_PASSWORD` / `SOC_JWT_SECRET is missing` | Create `.env` from `.env.example` and set the values. |
| Backend `db.startup_failed` / `/ready` is `not_ready` with `Authentication failed` in logs | The app user does not exist yet on this volume: run `scripts/create-mongo-app-user.sh`. |
| `port is already allocated` on 8080 | Set another `FRONTEND_PORT` in `.env`. |
| A service stays `unhealthy` | `docker compose logs <service>`. The backend waits for MongoDB; MongoDB needs ~20 s on first start. |
| Mongo auth fails after changing the password | The volume keeps the old credentials: `docker compose down -v`. |
| Deep link (e.g. `/alerts`) returns 404 | You are using `npm run preview` or another server; the Docker image has the SPA fallback. |
| UI shows API error state | Check `curl localhost:8080/health` and `docker compose logs backend`. |
| Stale UI after a code change | `docker compose up --build` (images are not rebuilt automatically). |

## Continuous integration

`.github/workflows/ci.yml` runs on pull requests and pushes to `main`, with read-only
permissions:

| Job | Checks |
|---|---|
| `backend` | `ruff check`, `ruff format --check`, `mypy`, `pytest --cov` against a `mongo:8` service container (Mongo tests are required, never skipped), `pip-audit` (runtime lockfile) |
| `frontend` | Prettier, ESLint, `tsc`, Vitest, production build, `npm audit` (high+) |
| `collector` | `ruff`, `mypy`, unit and process tests, and contract tests against the real backend code and a `mongo:8` service container |
| `docker` | `docker compose config`, build of both images (not pushed) |
| `secrets` | gitleaks over the full git history |

uv and npm caches are enabled. Dependabot (`.github/dependabot.yml`) opens weekly updates for
uv, npm, Docker base images and GitHub Actions. Run the same checks locally with the
commands in the quick-start sections above. Gitleaks locally:
`docker run --rm -v "$PWD:/repo" ghcr.io/gitleaks/gitleaks:v8.30.1 git /repo`.

## Git workflow

- `main` is always releasable and will be protected (PR + passing CI required) once CI
  exists.
- One branch per milestone, named `<type>/<short-description>`:
  `feat/…`, `fix/…`, `docs/…`, `chore/…`, `test/…`, `refactor/…`.
- Open a PR into `main` using the PR template. **PRs are merged only with the project
  owner's approval.**
- Prefer small, focused commits; squash-merge is not required, so the commit history
  should stay meaningful.

### Commit messages: Conventional Commits

```
<type>(<optional scope>): <imperative summary, ≤ 72 chars>

<optional body: what and why>
```

Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `chore`, `ci`, `build`, `style`.

Examples:

```
feat(detection): add password spraying rule mapped to T1110.003
fix(auth): revoke token family on refresh token reuse
docs: add architecture and security design
```

## Coding standards

**Backend:** `ruff` (lint + format), `mypy` (strict on `app/`), type hints everywhere,
Pydantic v2 models at boundaries, no business logic in routers, repositories are the only
layer that touches MongoDB.

**Frontend:** TypeScript `strict`, ESLint + Prettier, feature-folder structure, Tailwind
theme tokens instead of raw colors (the default Tailwind palette is disabled), Zod validation
of API responses, no `dangerouslySetInnerHTML`, and simulated data imported only by the
dashboard composition root (enforced by ESLint and a test).

## Testing

| Layer | Tooling | Scope |
|---|---|---|
| Backend unit | pytest | services, parsers, rules, ML features (no DB) |
| Backend integration | pytest + httpx + MongoDB service | routers + repositories |
| Security | pytest | authn/authz matrix, injection, response safety (see [security.md](security.md#15-security-testing)) |
| Scenario (E2E) | pytest + synthetic generators | scenario → expected alerts/incidents (there is no separate simulator package; see [simulation.md](simulation.md)) |
| Collector | pytest | unit and process tests (standard library only), contract tests against the real backend, opt-in Docker labs (see `collector/README.md`) |
| Frontend | Vitest + Testing Library + MSW (jsdom) | components, hooks, API client, routing, design-token contrast, architecture rules |

A milestone is "done" only when its tests pass locally and in CI.

## Secrets

Never commit `.env` files, credentials, tokens, private keys or real IPs/usernames.
Use `.env.example` with placeholders. CI runs gitleaks.

## Documentation

Docs live in `docs/`. Significant decisions get an ADR in `docs/adr/` using the template
in [adr/README.md](adr/README.md).

## ML anomaly detection (Day 9)

```bash
cd backend
uv run pytest tests/unit/ml -q                # features, model, secure loading, evaluation protocol
uv run pytest tests/integration/test_ml_*.py  # scoring, alerts, API, CLI (needs TEST_MONGODB_URI)
uv run python -m app.cli ml-train --data synthetic   # demo model on SIMULATED data
uv run python -m app.cli ml-score                    # one scoring pass
```

Settings are `SOC_ML_*` (see `app/core/config.py` and `docs/ml-anomaly-detection.md`). ML is off
until `SOC_ML_ENABLED=true`. Never describe synthetic-data metrics as production accuracy.
