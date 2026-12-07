# Architecture Decision Records

An ADR records one significant decision, its context and its consequences.
ADRs are immutable once accepted. To change a decision, add a new ADR that supersedes
the old one.

| # | Title | Status |
|---|---|---|
| [0001](0001-modular-monolith.md) | Modular monolith with FastAPI | Accepted |
| [0002](0002-in-process-event-bus.md) | In-process async event bus behind an interface | Accepted |
| [0003](0003-simulated-response-only.md) | Automated response is simulated only | Accepted |
| [0004](0004-jwt-with-rotating-refresh-tokens.md) | Short-lived JWT + rotating opaque refresh tokens | Accepted |
| [0005](0005-mongodb-document-store.md) | MongoDB with PyMongo's async API | Accepted |
| [0006](0006-isolation-forest-anomaly-detection.md) | IsolationForest anomaly detection: advisory ML alerts, verified artifacts, synthetic evaluation | Accepted, implemented Day 9 |
| [0007](0007-mitre-attack-mapping.md) | MITRE ATT&CK mapping as rule metadata | Accepted |
| [0008](0008-day5-backend-core-decisions.md) | Backend core: scoped decisions for authentication, ingestion and event storage | Accepted |
| [0009](0009-day6-detection-engine.md) | Detection engine: scoped decisions | Accepted |
| [0010](0010-day7-alert-and-incident-management.md) | Alert investigation and incident management | Accepted |
| [0011](0011-refresh-token-implementation.md) | Refresh-token implementation (extends 0004) | Accepted |
| [0012](0012-realtime-sse-invalidation.md) | Realtime via polling plus SSE invalidation | Accepted |
| [0013](0013-long-horizon-authentication-rules.md) | Long-horizon authentication rules (slow, spray, distributed); ship disabled | Accepted (experimental) |
| [0014](0014-linux-collector.md) | Linux authentication log collector | Accepted, implemented Day 12 |
| [0015](0015-nginx-collector.md) | Nginx access and error log collection | Accepted, implemented Day 13 |
| [0016](0016-operator-visibility.md) | Operator visibility: audit read API, event filters, operator UI and secret handling | Accepted (Day 14) |
| [0017](0017-geoip-and-suspicious-login.md) | GeoIP enrichment (offline MMDB) and suspicious-login rules | Accepted (Day 15, experimental) |
| [0018](0018-incident-auto-grouping.md) | Incident auto-grouping: correlation rule, lifecycle, idempotency and override | Accepted (Day 16) |
| [0019](0019-simulated-response-playbooks.md) | Simulated response playbooks: closed registry, approval lifecycle, immutable snapshots, recovery | Accepted (Day 17) |

## Template

```markdown
# NNNN. Title

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD

## Context
## Decision
## Consequences
## Alternatives considered
```
