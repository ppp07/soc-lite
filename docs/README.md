# SOC-Lite Documentation

| Document | Contents |
|---|---|
| [architecture.md](architecture.md) | System overview, backend and frontend architecture, data-flow and infrastructure diagrams, APORIA as an external source, ADR index |
| [setup.md](setup.md) | Prerequisites, local development from source, Docker Compose setup, first administrator and ingestion source, troubleshooting |
| [configuration.md](configuration.md) | Reference of every backend, Compose, collector and frontend setting, with production-versus-development behaviour |
| [api-reference.md](api-reference.md) | Canonical endpoint reference: routes, roles, request fields, limits, status codes |
| [collectors.md](collectors.md) | The components that read logs and send events to SOC-Lite |
| [detection-rules.md](detection-rules.md) | Detection engine and rule reference |
| [alerts-and-incidents.md](alerts-and-incidents.md) | How detections become alerts, the analyst workflow, and incident grouping |
| [documentation-audit.md](documentation-audit.md) | Day 28 audit: coverage matrix, defects found in older documents, checks run, remaining gaps |
| [KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md) | Days 29 and 30: 21 known limitations, each confirmed or suspected, with release impact, plus future scope |
| [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md) | Day 29: local-release checklist, every item labelled Verified, Requires configuration, Not verified or Blocked |
| [FINAL-SYSTEM-VERIFICATION-REPORT.md](FINAL-SYSTEM-VERIFICATION-REPORT.md) | Day 30: final verification, real-stack versus mock-based results, demonstration results, security findings, regression comparison |
| [DEMO-EXECUTION-CHECKLIST.md](DEMO-EXECUTION-CHECKLIST.md) | Day 30: step-by-step demonstration script with expected results and evidence references |
| [ARCHITECTURE-AND-WORKFLOW.md](ARCHITECTURE-AND-WORKFLOW.md) | Day 30: one-page architecture, topology and workflow summary for evaluators |
| [presentation/EVALUATION-PRESENTATION.md](presentation/EVALUATION-PRESENTATION.md) | Day 30: evaluation slide deck with speaker notes |
| [day-30-evidence/README.md](day-30-evidence/README.md) | Day 30: index of the 31 evidence files |
| [DAY-29-FINAL-TESTING-REPORT.md](DAY-29-FINAL-TESTING-REPORT.md) | Day 29: regression, deployment, collector, security and end-to-end results and the release assessment |
| [aporia-integration.md](aporia-integration.md) | SOC-Lite's side of the APORIA e-commerce integration |
| [database-schema.md](database-schema.md) | MongoDB collections, fields, indexes, ER diagram |
| [api.md](api.md) | REST API design and conventions, including the Server-Sent Events stream (the endpoint catalogue is [api-reference.md](api-reference.md)) |
| [ml-anomaly-detection.md](ml-anomaly-detection.md) | Isolation Forest design, data provenance, evaluation protocol, limitations |
| [security.md](security.md) | Security architecture, audit logging, threat model, security testing |
| [integrations.md](integrations.md) | External log sources: the source registry, API keys, what has and has not been tested |
| [geoip-and-suspicious-login.md](geoip-and-suspicious-login.md) | Operator guide to offline GeoIP and the suspicious-login rules |
| [ecommerce-detection-coverage.md](ecommerce-detection-coverage.md) | What SOC-Lite does with each event the APORIA storefront sends, and the detections added for it |
| [ecommerce-e2e-validation.md](ecommerce-e2e-validation.md) | Record of a run of the real APORIA storefront against SOC-Lite |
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
| [roadmap.md](roadmap.md) | Milestone status (Days 1–13 reconciled, Days 14–27 summarised) and the plan |
| [adr/](adr/README.md) | Architecture decision records |

Start with [setup.md](setup.md) to run the project and [configuration.md](configuration.md) for its
settings; the developer guide covers workflow and standards.
