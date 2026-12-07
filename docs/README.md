# SOC-Lite Documentation

| Document | Contents |
|---|---|
| [architecture.md](architecture.md) | System context, containers, event pipeline, modules, diagrams |
| [database-schema.md](database-schema.md) | MongoDB collections, fields, indexes, ER diagram |
| [api.md](api.md) | REST API design and conventions, including the Server-Sent Events stream |
| [ml-anomaly-detection.md](ml-anomaly-detection.md) | Isolation Forest design, data provenance, evaluation protocol, limitations |
| [security.md](security.md) | Security architecture, audit logging, threat model, security testing |
| [day11-reliability.md](day11-reliability.md) | Day 11 reliability work: version-based alert merging, failure visibility, ML startup, limitations, test coverage |
| [day12-collector-lab.md](day12-collector-lab.md) | Day 12 Linux authentication collector: lab results and known gaps |
| [day13-nginx-lab.md](day13-nginx-lab.md) | Day 13 Nginx collector: lab results, deployment requirements (permissions, capabilities), threshold evidence, limitations |
| [ecommerce-integration-contract.md](ecommerce-integration-contract.md) | Day 20 contract for an external web application sending security events: authentication, event fields, idempotency, retries, limits, privacy rules, e-commerce event examples (tested against the real API) |
| [day19-demonstration-guide.md](day19-demonstration-guide.md) | How to reproduce the Day 19 real-system lab: real sshd, sudo and nginx, the real collector and backend, scenarios A to F, the browser walkthrough, cleanup, troubleshooting |
| [day19-demonstration-report.md](day19-demonstration-report.md) | What the Day 19 reference run showed (65 of 65 checks), with identifiers, screenshots, the defect found, and the limits |
| [day18-hardening-report.md](day18-hardening-report.md) | Day 18 validation report: end-to-end pipeline, scenario accuracy on the controlled dataset, security findings by severity, Docker resilience, performance baselines, known limitations |
| [response-playbooks.md](response-playbooks.md) | Operator guide to simulated response playbooks: safety boundary, roles, writing and running playbooks, recovery |
| [mitre-attack.md](mitre-attack.md) | MITRE ATT&CK mapping for detection rules |
| [simulation.md](simulation.md) | Synthetic datasets and planned attack scenarios (status banner inside) |
| [frontend.md](frontend.md) | Frontend architecture, design system, pages and current limitations |
| [development.md](development.md) | Developer guide: workflow, commits, standards, testing |
| [roadmap.md](roadmap.md) | Milestone status (Days 1–13 built) and the Days 12–30 plan |
| [adr/](adr/README.md) | Architecture decision records |

Quick-start instructions are in the root README and the developer guide; a full deployment guide
is planned (see the roadmap).
