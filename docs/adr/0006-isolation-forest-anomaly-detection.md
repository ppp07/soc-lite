# 0006. IsolationForest for anomaly detection

- Status: Accepted; implemented Day 9 (revised from the 2026-11-26 draft)
- Date: 2026-11-26, revised 2026-12-01

## Context

ML-based anomaly detection must complement rule-based detection, run on CPU with scikit-learn,
and work without large labelled datasets. There is no real labelled attack data in this project,
so any accuracy figure we can produce is about simulated data, and the design has to keep that
distinction visible. A scikit-learn artifact is a pickle, so loading one is code execution.

## Decision

**Model and features.** `IsolationForest` (unsupervised) over one vector per (source IP,
completed 15-minute window) with ten bounded features (event volume, failure/denial/success
shares, distinct accounts/destinations/sources/actions, burstiness, high-severity share). Windows
with fewer than 5 events are not scored; training refuses fewer than 300 windows. The alert
threshold is the 99th percentile of the *training* scores.

**Advisory only.** An ML score produces an alert document (`source = "ml"`, `rule_key =
"ml.anomaly"`) and nothing else. It never blocks, locks or modifies users, IPs, API keys,
sessions, sources or ingestion. Severity is capped at high. The rule engine is not changed, and
does not import the ML package.

**Integration.** ML alerts go through the existing persistence path
(`detection.service.persist_detection`, extracted from the rule engine so both share
deduplication, merge and closed-alert suppression). They carry model version, anomaly score,
threshold, window, training-data kind, top deviating measures and a plain-language explanation.
The rule engine's alert shape is unchanged (`source` defaults to `rule`).

**Execution.** Never inside a request. An optional interval task, a CLI command, or an
admin-started background task (`202`). One run at a time per process with its own lock, bounded
events/windows/alerts per run, CPU work in a worker thread with a timeout. `run()` never raises.

**Artifacts (secure loading).**
- Written only by the operator CLI (`ml-train`) into one fixed directory (mode 0700; files 0600,
  created with `O_EXCL`). No upload, train, activate or delete endpoint exists.
- The trusted manifest is a document in MongoDB (`ml_models`: version, file name, SHA-256, size,
  threshold, baseline, feature order, library versions, training provenance, metrics). Files and
  manifest are separate trust domains. At most one manifest is `active` (unique partial index).
- Load: file name must match a strict pattern (no separators or traversal), be a regular
  non-symlink file, not group/other-writable, match the manifest size; the SHA-256 of the exact
  bytes is compared in constant time **before** deserialization, and those same bytes are
  loaded (no check-then-open race). The artifact holds only the estimator; the result is
  type-checked and cross-checked against the manifest's feature count. Models built with other
  scikit-learn/NumPy versions or feature-schema versions are refused.
- Tamper signals are audited as `ml.integrity_failure` (reason code only, once per distinct failure
  per process; operational failures such as a missing file or library drift are not tamper events);
  model registration is audited as `ml.model_register`.
- Residual risk: write access to both the directory and the collection is code execution.

**Data and evaluation honesty.**
- Training data is `synthetic` (simulated generator) or `stored_events` (this deployment's own,
  unlabelled events, minus windows already flagged by rules). The kind is stored in the manifest,
  shown on the ML page and on every ML alert.
- Synthetic evaluation: disjoint entities, later evaluation period (asserted), threshold from
  training only, imbalance-aware metrics (precision, recall, FPR, F1, ROC AUC, average precision,
  prevalence, projected precision at lower prevalence), per-scenario recall including a
  deliberately subtle scenario, unscorable attacks counted as missed. All labelled simulated.
- The report includes 95 % Wilson intervals (the evaluation set holds only 40 injected attack
  windows, so point estimates are loose), a sample-size notice, and a 10-seed sweep is documented.
  Benign evaluation traffic shares the training profiles, so the FPR is optimistic.
- Stored-data training reports precision/recall/FPR as unavailable and a holdout alert rate on
  the newest 20 % of windows.

**Feedback.** Analysts record a verdict per ML alert (one per analyst, replaceable, audited
without the free-text note). Verdicts are counted and shown; the verdict-based precision stays
unavailable until 20 alerts are judged. Feedback is **not** used to retrain or retune: it would
let any analyst steer the detector (poisoning), so changes to the model remain an operator action.

## Consequences

- No labels needed for training; fast to train and score on CPU.
- Feature quality drives results; features and the pipeline are unit-tested.
- About 1 % of baseline windows alert by construction; per-run alert caps bound volume.
- Adds scikit-learn, NumPy, SciPy and joblib to the backend image.
- Metrics from synthetic data must never be quoted as production accuracy (see
  `docs/ml-anomaly-detection.md`, Limitations).
- The rule engine and the ML scorer can fail independently.

## Alternatives considered

- **One-Class SVM:** slower, more sensitive to scaling.
- **Autoencoders:** require a deep-learning stack; out of scope.
- **Supervised classifiers:** need labelled real data we do not have.
- **Storing the model without pickle (e.g. re-fitting from stored features at startup):** avoids
  deserialization entirely but costs training time at every start and makes the model depend on
  mutable data. Rejected in favour of verified artifacts; revisit if the residual risk is judged
  too high.
- **HMAC-signed manifest file instead of a database record:** needs a signing key to manage;
  the database already is the system of record and is a separate trust domain.
- **Retraining from analyst feedback:** rejected (poisoning, drift without review).
- **Scoring inside the detection run:** rejected; it would couple ML failure and latency to the
  rule engine.
