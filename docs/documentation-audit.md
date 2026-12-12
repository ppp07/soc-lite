# Documentation audit and coverage matrix (Day 28)

Record of the Day 28 documentation pass: what existed, what was wrong, what was added, and how it was checked.
Everything in the new documents was verified against the source on `main` at `9825730` (Days 1 to 27 merged) unless a
document says otherwise.

## 1. Coverage matrix

| Area | Primary document | Before Day 28 | After Day 28 | Verified against |
|---|---|---|---|---|
| Overview and quick start | [../README.md](../README.md) | stale (10 rules, "no collectors", Days to 11) | rewritten; links every document | repository history, rule registry, compose file |
| Architecture | [architecture.md](architecture.md) | stale (collectors and response "planned", 10 rules, modules that do not exist) | rewritten: system, backend, frontend, data flow, infrastructure, 4 Mermaid diagrams | `backend/app`, `frontend/src`, `docker-compose.yml`, nginx config |
| Setup | [setup.md](setup.md) | missing (only [development.md](development.md)) | new: prerequisites with versions, local, Docker, first admin, source and key, troubleshooting | lock files, `pyproject.toml`, `package.json`, CI, `app.cli --help`, `docker compose config` |
| Configuration | [configuration.md](configuration.md) | missing | new: all 62 backend settings (checked against `Settings.model_fields`), Compose variables, collector variables and TOML keys, frontend build variables | `core/config.py`, compose, `.env.example`, collector `config.py` |
| API reference | [api-reference.md](api-reference.md) | partial and wrong in [api.md](api.md) | new: 67 endpoints (checked against the generated OpenAPI), auth, errors, pagination, limits | `create_app().openapi()`, routers, schemas |
| API design and conventions | [api.md](api.md) | out of date (wrong roles, routes and parameters that do not exist) | corrected; endpoint tables replaced by links | same |
| Collectors | [collectors.md](collectors.md) | only lab reports | new: the one collector program, sources, config, parsing, delivery, failure behaviour, status table | `collector/src`, `--help`, a stub-server end-to-end run |
| Detection | [detection-rules.md](detection-rules.md) | partial (e-commerce rules only; [mitre-attack.md](mitre-attack.md) had unbuilt features) | new: engine and all 22 rules (checked against `ALL_RULES`) | `detection/**`, rule registry, tests |
| Alerts and incidents | [alerts-and-incidents.md](alerts-and-incidents.md) | ADRs only | new: alert and incident lifecycles, correlation, roles, synthetic investigation | `detection/workflow*`, `incidents/**`, frontend features |
| Security | [security.md](security.md) | many claims contradicted by the code | rewritten and corrected | auth, api_keys, compose, Dockerfiles, nginx, audit enum |
| APORIA integration | [aporia-integration.md](aporia-integration.md), [ecommerce-integration-contract.md](ecommerce-integration-contract.md) | contract only, partly stale | new SOC-Lite-side guide; contract descriptions corrected (behaviour unchanged) | ingestion code; APORIA `src/lib/security-events`, `src/lib/soc` |
| Database | [database-schema.md](database-schema.md) | not re-audited in Day 28 (anchors fixed) | unchanged except links | n/a |
| Frontend design | [frontend.md](frontend.md) | not re-audited in Day 28 | unchanged; architecture summary now in architecture.md section 4 | n/a |
| Testing | [development.md](development.md#testing), [setup.md](setup.md#26-tests-lint-types-formatting) | in development.md | stale items fixed; commands in setup.md | `package.json`, `pyproject.toml`, CI |
| Deployment | [setup.md](setup.md#3-docker-setup), [architecture.md](architecture.md#5-infrastructure) | scattered | Docker Compose only; limits stated (no production deployment guide exists) | compose, Dockerfiles |

## 2. Defects found in existing documentation

| Document | Problem | Resolution |
|---|---|---|
| README.md | Rule count, status, "no collectors", feature table, diagram all stale | rewritten |
| architecture.md | Described `alerts`, `parsing`, `simulator` modules that do not exist; collectors/GeoIP/response "planned"; ADR table wrong | rewritten |
| api.md | Wrong role table (approvals, ML run), dashboard parameters and routes that do not exist (`/dashboard/mitre`, `interval`), 13 of 22 rule keys, "audit not built", misleading error example | corrected |
| security.md | RS256 option, per-username rate limits, refresh cookie always `Secure`, "self-monitoring", audit actions not in the enum, audit user agent, regex search escaping, placeholder-secret refusal, a non-existent secrets script | corrected |
| mitre-attack.md | Incident technique aggregation and a heatmap that are not implemented; wrong model fields | corrected |
| ecommerce-detection-coverage.md | "Windows are fixed epoch buckets" (they are sliding; only the fingerprint is bucketed); incident grouping wording | corrected |
| ecommerce-integration-contract.md | Sender described as "planned"; metadata key limit missing; per-category scanning missing; 503 and 422 semantics; unknown-field handling; limits shown as fixed | corrected; promised behaviour unchanged |
| development.md | "Through Day 11", collector CI job missing, `ml-train` without `uv run` | corrected |
| adr/0009, adr/0014 | Late-arrival path not mentioned; `login` source app and `--from-start` flag do not exist | notes added / corrected |
| collector/README.md | Allowed-apps list omitted `su` and `nginx` | corrected |
| roadmap.md | Stopped at Day 13 | later milestones added |

## 3. Behaviours the documentation now states that differ from earlier reports

- **Automatic correlation and detection defaults.** The code default for `SOC_INCIDENT_CORRELATION_ENABLED` is off and
  for `SOC_DETECTION_INTERVAL_SECONDS` is `0` (on demand). `docker-compose.yml` and `.env.example` set correlation to
  `true` and detection to 60 seconds, so a default Compose stack groups incidents automatically. Earlier validation
  reports describe correlation as "off by default"; that is true of the code, not of the Compose stack.
- **`SOC_LOG_JSON`.** `.env.example` said `false`; the code and Compose default is `true`. **Resolved on Day 29:** the
  example now says `true`.
- **CORS and the UI port.** Compose defaulted `SOC_CORS_ALLOWED_ORIGINS` to the Vite origin, so refresh and logout
  returned 403 and a page reload signed the user out. Day 28 documented this as a limitation; Day 29 confirmed it in a
  browser and **fixed it**: the Compose default is derived from `FRONTEND_PORT`, `.env.example` no longer pins it, and a
  regression test covers the three files. See [DAY-29-FINAL-TESTING-REPORT.md](DAY-29-FINAL-TESTING-REPORT.md).

## 4. Checks run

| Check | Result |
|---|---|
| Internal links and anchors in README, `docs/**`, backend and collector READMEs | all resolve (one false positive: the checker drops underscores that GitHub keeps) |
| API routes: documented vs `create_app().openapi()` | 67 and 67, sets identical (paths documented without the `/api/v1` prefix) |
| Settings: `Settings.model_fields` vs configuration.md | 62 of 62 documented; no documented name missing from code, Compose or collector |
| Rules: `ALL_RULES` vs detection-rules.md | 22 of 22 documented; thresholds spot-checked against `default_params()` |
| Example JSON in the API reference | 14 of 16 validated against the real pydantic models |
| Collector example events | produced by running the real parser and mapper on synthetic lines |
| Mermaid | 9 diagrams checked for diagram type, balanced brackets and quotes. **No renderer was run** (installing one was not permitted in this environment), so rendering on GitHub is unverified |
| Secret scan (gitleaks v8.30.1) over every changed or added file | no leaks (one placeholder in an example was rewritten because CI's scan flags it) |
| Contract and documentation-driven tests (`test_ecommerce_contract`, `test_source_e2e`, `test_ecommerce_detection`) | 75 passed |
| `ruff check`, `ruff format --check`, `npm run typecheck` (setup pass) | clean |

## 5. Known gaps in the documentation

- MongoDB out-of-memory troubleshooting has no verified fix in the source or reports, so setup.md says so instead of
  guessing.
- The systemd unit in `collector/README.md` was never run; collectors.md reproduces it with that caveat.
- Behaviour on distributions other than the lab images, real GeoIP accuracy, and production-scale volumes are not
  documented because they were not tested.
- Latency and capacity figures come from single-machine loopback runs.
- There is no production deployment guide; the Compose stack is for learning and demonstration.
- [database-schema.md](database-schema.md), [frontend.md](frontend.md), [integrations.md](integrations.md) and the
  day-numbered reports were not re-audited line by line in Day 28.
