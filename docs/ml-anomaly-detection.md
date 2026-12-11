# ML Anomaly Detection (Day 9)

> Status: **implemented**, advisory only. Decision record: [ADR-0006](adr/0006-isolation-forest-anomaly-detection.md).
> Read [Limitations](#limitations) before relying on any figure on this page.

The rule engine ([ADR-0009](adr/0009-day6-detection-engine.md)) stays the primary detector and
is untouched. The ML detector complements it: it flags activity that is *statistically unusual
compared with a baseline*, which can surface patterns no rule was written for. It cannot tell
malicious from unusual-but-legitimate, so every ML alert is a prompt for an analyst to look.

## What it does

1. **Features.** Events are grouped by **source IP** and a fixed, epoch-aligned time window
   (default 15 min). Only *completed* windows with at least `SOC_ML_MIN_EVENTS_PER_WINDOW` events
   (default 5) are scored. Ten features per window (`backend/app/modules/ml/features.py`): number
   of events, failed-authentication share, access-denial share, success share, distinct accounts,
   distinct destinations, distinct log sources, distinct actions, share of events in the busiest
   minute, high/critical-severity share. Counts are log-scaled; all values are bounded and finite.
2. **Model.** scikit-learn `IsolationForest` (200 trees, `max_samples=min(256, n)`, fixed seed,
   `n_jobs=1`). Score = `-score_samples`: about 0.5 means "indistinguishable from training data",
   closer to 1 means easier to isolate. Training refuses to run with fewer than
   `SOC_ML_MIN_TRAINING_WINDOWS` windows (default 300).
3. **Threshold.** The 99th percentile of the **training** scores, computed before any evaluation
   data is seen. By construction about 1 % of baseline-like windows will exceed it, so a busy
   network produces some false alarms; `SOC_ML_MAX_ALERTS_PER_RUN` (default 25) bounds alert volume.
4. **Alert.** A window at or above the threshold becomes an alert with `source = "ml"`,
   `rule_key = "ml.anomaly"`, created through the same persistence path as rule alerts
   (`persist_detection`): same fingerprinting (rule + entity + window bucket), same merge rules,
   and an alert an analyst has closed is never re-raised. Severity is low/medium/high by how far
   the score exceeds the threshold and is **never critical**. No ATT&CK mapping is attached,
   with the reason stored (an outlier is not a technique).
5. **Explanation.** Each alert lists up to three measures that deviate most from the training
   baseline (robust median and MAD), in plain words ("share of failed authentications is higher
   than usual: 0.97 against a typical 0.05"), plus score, threshold, model version, window, and
   what the model was trained on. This is a *baseline comparison*, not an exact attribution of the
   forest's decision (IsolationForest has none), and the UI says so.
6. **Feedback.** Analysts (or admins) mark an ML alert *real activity / false alarm / not sure*
   (`PUT /alerts/{id}/ml-feedback`, one verdict per analyst per alert, replaceable). Verdicts are
   recorded and shown as a count; **precision from verdicts is "unavailable" until 20 alerts are
   judged**. Feedback never changes the alert, the model or the threshold: automatic retraining
   from analyst input would let any analyst steer the detector.

## How it runs (never inside a request)

| Trigger | Notes |
|---|---|
| Interval task in the API process | `SOC_ML_ENABLED=true` and `SOC_ML_INTERVAL_SECONDS > 0` |
| `python -m app.cli ml-score` | one pass; always prints the run summary as JSON. Exit `0` for status `ok`, `no_model` or `disabled` with no persistence errors; exit `1` for `error`, `model_error`, `timeout` or `persist_errors > 0` (alerts already created are kept; a rerun creates only what is missing). Database or configuration failures also exit `1`, with no summary |
| `POST /ml/run` (admin) | starts a background task and returns `202` immediately; `409` if a run is starting or running, or ML is off. Two simultaneous requests: one `202`, one `409` |

**Run lifecycle (Day 11).** One scoring run at a time per process: the lock and the `starting`
reservation behind `POST /ml/run` are process-local, not distributed, and ML shares no lock with
rule detection. Repeated scoring of the same window never duplicates an alert (unique fingerprint)
and merges are version-checked (see [day11-reliability.md](day11-reliability.md)). On a merge the
alert's explanation (title, description, details, severity reason and the `ml` subdocument) moves
together and only to a *stronger* score; a weaker rescore adds evidence and widens the time range
but never overwrites the stronger explanation. Persistence errors are counted in `persist_errors`
(summary, `ml.run` log line and `ml-score` exit code).

Bounds per run: events scanned (`SOC_ML_MAX_EVENTS_PER_SCAN`, newest kept), windows scored
(`SOC_ML_MAX_WINDOWS_PER_RUN`), alerts created (`SOC_ML_MAX_ALERTS_PER_RUN`) and an inference
timeout (`SOC_ML_INFERENCE_TIMEOUT_SECONDS`). Scoring runs in a worker thread so the event loop
keeps serving requests. (A timed-out thread cannot be killed; its input is bounded, so it ends on
its own.)

**Failure isolation.** `MlScoringService.run` never raises: a missing model, a corrupt or
tampered artifact, a hand-edited manifest, an inference error, a timeout or a database error
becomes a run status (`no_model`, `model_error`, `timeout`, `error`) and a log line. It shares no
lock or state with the rule engine, the rule engine never imports the ML package (a test
enforces this), and a test runs the rule engine after each kind of ML failure.

**No automatic action.** The ML package cannot import user, API-key, source, ingestion,
session or incident services (enforced by a test). Its only side effect is an alert document.
Nothing is blocked, locked or rejected because of a score. Response automation stays simulated
([ADR-0003](adr/0003-simulated-response-only.md)).

## Training data: synthetic versus real

There is **no real labelled attack data** in this project. Two sources exist, always recorded
in the model manifest, shown on the ML page and stamped on every ML alert:

| `data_kind` | Created by | Evaluation |
|---|---|---|
| `synthetic` | `ml-train --data synthetic` | Labelled **simulated** scenarios; precision/recall/FPR computed, marked "Simulated data" |
| `stored_events` | `ml-train --data stored [--days N]` | **No labels**: precision/recall/FPR are `null` ("Unavailable"). Reports a holdout alert rate instead |

The synthetic generator (`backend/app/modules/ml/synthetic.py`) writes five benign host
profiles (workstation, web client, service account, VPN gateway, admin jump host) with
business-hours variation, and five attack scenarios (brute force, password spray, denied-connection
scan, volume burst, low-and-slow). All of these were designed by this project's authors. Results on
them show that the model separates *these simulated patterns*.

Training on `stored_events` excludes windows that overlap a rule-generated alert (less
contamination by known attacks) but cannot remove attacks nobody detected. Anything unusual
that is common in the stored data becomes "normal" to the model.

## Evaluation protocol and leakage controls

* Training and evaluation use **disjoint entity pools** (different IP ranges) and the
  evaluation period starts **after** the training period; both are asserted in code and tested.
* The **threshold comes from training scores only**; nothing is tuned on evaluation data.
* Stored-data training holds out the **newest 20 %** of windows; the threshold comes from the
  older 80 %.
* Attacks are rare (about 2 % of evaluation windows), so accuracy is not reported. Precision,
  recall, false-positive rate, F1, ROC AUC and average precision are reported with the attack
  prevalence, and precision is *projected* to 1 % and 0.1 % prevalence from the measured recall
  and FPR (labelled a projection). At low prevalence most alerts are false alarms even when FPR
  is below 1 %.
* Attack windows too small to be scored count as missed in `recall_overall`.
* Per-scenario recall is reported, including the deliberately subtle low-and-slow scenario.

### Latest synthetic result

Seed `20261201`; 1,689 scored training windows (20 hosts × 96 windows), threshold 0.648; evaluation
on 20 other hosts plus **40 injected attack windows** (1,719 scored windows, 1,679 benign):

| Metric | Value | 95 % interval (Wilson) |
|---|---|---|
| Precision (37 of 50 alerts) | 74.0 % | 60.4 – 84.1 % |
| Recall (37 of 40 attacks) | 92.5 % | 80.1 – 97.4 % |
| False-positive rate (13 of 1,679 benign) | 0.77 % | 0.45 – 1.32 % |
| ROC AUC | 0.997 | not computed |
| Average precision | 0.884 | not computed |

| Scenario (windows detected / injected) | Recall | 95 % interval |
|---|---|---|
| Brute force (12 / 12) | 100 % | 75.8 – 100 % |
| Password spray (6 / 6) | 100 % | 61.0 – 100 % |
| Denied-connection scan (10 / 10) | 100 % | 72.3 – 100 % |
| Volume burst (6 / 6) | 100 % | 61.0 – 100 % |
| Low-and-slow (3 / 6) | 50 % | 18.8 – 81.2 % |

**Spread across seeds.** Re-running the entire protocol (new training *and* evaluation data, still
disjoint) for seeds 1–10 (`seed_sweep`): precision 61.5 – 78.7 % (mean 69.2 %), recall 90 – 100 %
(mean 95.3 %), false-positive rate 0.61 – 1.50 % (mean 1.04 %), ROC AUC 0.995 – 0.999. The headline
seed is therefore a typical draw, not a lucky one, but precision in particular moves by ±8 points.

#### What 40 attack windows can and cannot tell you

* **Small sample.** One missed attack moves recall by 2.5 points; the intervals above are wide
  (recall could plausibly be 80 % or 97 %), and per-scenario figures rest on 6–12 windows each.
  The scenario that is not "easy" (low-and-slow) has 6 windows, so "50 %" means "somewhere between
  about 1 in 5 and 4 in 5".
* **The intervals quantify sampling noise only.** They assume independent windows. The attacks are
  parametric variations of five templates written by this project, so they are far less diverse
  than real intrusions; the intervals say nothing about how well the simulation resembles real
  attacks.
* **Attacks were designed with the features in mind.** The blatant scenarios are exactly what
  these ten features measure, so near-perfect recall on them is expected, not impressive. Only the
  low-and-slow scenario was built to be hard, and the model misses half of it.
* **Benign evaluation traffic is optimistic.** It is drawn from the *same* five simulated profiles
  as the training traffic (different hosts, later period, different random stream, but the same
  statistical behaviour). Real networks drift, contain odd-but-legitimate hosts and are not
  stationary, so the real false-positive rate is likely higher than 0.77 %. Nothing here measures
  distribution shift.
* **Prevalence is far higher than reality.** Attacks are 2.3 % of evaluation windows. At 1 % and
  0.1 % prevalence the measured recall and FPR project precision to about 54 % and 11 %
  (a projection, not a measurement).

These figures describe simulated data produced by this project. They are not production accuracy,
and a different generator would give different figures. Reproduce with `ml-train --data synthetic`
(the report, including intervals, is stored in the manifest and shown on the ML page) or
`uv run pytest tests/unit/ml/test_evaluation.py`.

#### Methodology checks that are tested

* Training and evaluation entities are disjoint, and every evaluation event is after every
  training event (asserted in code and tested).
* The threshold cannot depend on evaluation data: two runs with identical training setup but
  entirely different evaluation sets produce the identical threshold and training scores
  (`TestMethodology`), and it equals the 0.99 quantile of the training scores.
* Results are identical across separate processes with different `PYTHONHASHSEED` values, and
  within one process, for a given seed.
* Synthetic and stored-event models are distinguished in the manifest (`data_kind`), on the ML page
  and on every ML alert; stored-event models report precision, recall and FPR as unavailable.

## Model artifacts and integrity

See [security.md §12](security.md#12-ml-model-integrity). In short: artifacts are written only by
the operator CLI into one fixed owner-only directory; the trusted manifest lives in MongoDB
(`ml_models`); the SHA-256 of the exact bytes is verified before anything is unpickled; there is
no upload, train, select or delete endpoint.

## Operating it

```bash
# 1. Train (CLI only). Demo model on simulated data:
docker compose exec backend python -m app.cli ml-train --data synthetic
#    ...or on this deployment's own events (needs >= SOC_ML_MIN_TRAINING_WINDOWS windows):
docker compose exec backend python -m app.cli ml-train --data stored --days 14

# 2. Enable scoring: SOC_ML_ENABLED=true (and SOC_ML_INTERVAL_SECONDS for automatic runs)
# 3. Score once, on demand:
docker compose exec backend python -m app.cli ml-score
```

Retrain after upgrading scikit-learn or NumPy: a model built with other library versions, or
another feature schema version, is refused rather than loaded.

## Limitations

* **Synthetic evaluation only.** No claim is made about detection accuracy on real traffic.
* **Entity = source IP.** NAT, proxies and shared gateways merge many users into one entity;
  per-user and per-host models are future work.
* **Ten features, no geography, no time-of-day deviation per entity.** Slow, low-volume attacks
  (low-and-slow) are partly missed even on synthetic data.
* **Unlabelled stored training** may learn attacker behaviour as normal, and its metrics are
  unavailable by design.
* **Explanations are baseline comparisons**, not exact model attributions.
* **False alarms are expected** (about 1 % of baseline windows by construction).
* **Feedback is not used for learning** and per-alert verdicts are not shown back on the alert page.
* **One model for the whole deployment**; no A/B comparison, drift monitoring or scheduled retraining.
* **Pickle-based artifacts** keep a residual risk: an attacker who can write both the model
  directory and the `ml_models` collection can execute code (both are already full compromise
  of the data tier).
* Thread-based inference timeouts stop waiting, not the thread.
* **Alert flooding.** Someone who can send traffic can try to make many windows look unusual; the
  per-run cap (`SOC_ML_MAX_ALERTS_PER_RUN`) bounds the volume per run but not over time.
* **Training-set poisoning.** Stored-event training learns whatever is common, including
  attacker-shaped noise injected beforehand; training is an operator action for that reason.
* **Small evaluation sample and optimistic benign traffic** (see the section above).

## Evaluation v2 (synthetic, Day 10)

A broader evaluation of this model (varied attack families and levels, benign look-alikes, stability,
sensitivity, baseline shifts and an alert-cap simulation) is in
[`docs/ml-evaluation-v2/report.md`](ml-evaluation-v2/report.md), with every seed's own numbers in
`results.json` beside it. It reproduces the figures above exactly, leaves the model, features,
thresholds and services untouched, and fits models in memory only.

Findings worth knowing here: the `high_severity_ratio` feature is constant in benign training data, so
the model cannot use it; distributed and heavily NAT-diluted attacks are not detected; and a few percent
of attack windows hidden in the training data disables detection. Drift signals are measured on simulated
shifts only (see `docs/ml-evaluation-v2/report.md` section 7): their no-drift false-alarm rates exceed
the nominal levels, so treat them as diagnostics, not triggers. Everything is simulated: none of it is accuracy on real traffic.

