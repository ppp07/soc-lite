# Day 10 observations: detection intelligence and monitoring

A running record of what the Day 10 batches found, kept next to the code so it is not lost.
Everything marked **synthetic** was produced from simulated traffic and simulated attacks written by
this project's authors. None of it is accuracy, precision, recall or a false-positive rate on a real
network.

## Batch 1: benign-traffic baseline (synthetic)

- A seeded, entirely benign corpus (14 days, 52 sources, about 210,000 events) replayed against the
  seven original rules with shipped defaults yields **136 alerts** (seed 20261210, 364 source-days):
  `auth.multiple_source_ips` 91, `auth.repeated_failed_login` 30, `auth.success_after_failures` 6,
  `access.repeated_denied` 4, `auth.brute_force` 2, `events.high_volume` 2, `auth.unusual_source_ip` 1.
- `auth.multiple_source_ips` is very sensitive to how accounts roam: all 91 alerts came from the
  hourly-rotating roaming users; the milder roaming users produced none.
- Reproduce: `python -m app.modules.detection.benchmark [--extended]`.

## Batch 2: late-arriving events

- Detection windows still use event time; `ingested_at` only widens which stored events are loaded.
- Limits: `auth.unusual_source_ip` will not alert on a late login older than its own recent window,
  and ML scoring does not re-score windows that late events later complete.

## Batch 3: long-horizon authentication rules (see ADR-0013 and its appendix)

- Three additive rules, disabled by default. Tiers for `auth.slow_brute_force`: Medium from 30 failures,
  High from 100, no Critical.
- **Two benign misconfigured-probe detections are documented, not tuned away.**
- **170 `auth.multiple_source_ips` alerts on the shared account `svc-batch` are a separate,
  existing-rule noise investigation; the rule was not modified.**
- **Scalability concern:** a full detection run over 200,000 authentication events took about 69 s and
  about 895 MB RSS, dominated by the original rules' own capped scans (the isolated long-horizon run:
  4.9 s, +100 MB). To be profiled later.
- Synthetic recall for the new rules (100% on the slow, spray and distributed scenarios, 0% on the
  three designed misses) reflects scenario ranges chosen against the thresholds. It is not real-world
  accuracy.
- Reproduce: `python -m app.modules.detection.attack_eval`.

## Batch 4: ML evaluation v2 (synthetic; the production model is unchanged)

Full report: `docs/ml-evaluation-v2/report.md`; machine-readable results with every seed's own
numbers: `docs/ml-evaluation-v2/results.json`. Reproduce with `python -m app.modules.ml.evaluation_v2`,
`python -m app.modules.ml.stability_v2` and `python -m app.modules.ml.report_v2`. Models are fitted in
memory only; nothing is registered, activated or retrained.

**Verified findings**

- **v1 is reproduced exactly** (headline and the seeds 1 to 10 sweep). v1 and v2 agree where the
  scenarios overlap: the four burst families are detected (100% window recall). v2 is a broader, harder
  test, not a different model.
- **Typical benign false-positive rate is about 0.9% to 1.0%** (v2: 0.92%, seeds 0.60% to 1.19%).
  Benign traffic that looks like an attack is flagged every time (retry storms and vulnerability scans:
  100%).
- **Structural blind spots, measured:** distributed attacks are never scored (every per-IP window is
  too small); NAT dilution collapses between 1:1 (100%) and 1:10 (2.5%); two events per window over a day
  is never scored; a compromised host recalls 10% at a 5% attack share and 2.5% at 20%.
- **`high_severity_ratio` is dead.** It is constant 0 in every benign training set (20 of 20 seeds), so
  the forest can never split on it. Giving attack events High severity changes nothing (arm B_as_v1 is
  identical to arm B). The earlier hypothesis that v1's burst recall was inflated by it is refuted.
- **Training contamination is severe.** 2% attack windows in the training data moves the threshold
  from 0.648 to 0.750 and burst-attack recall to 0%; 10% also leaves recall near 0%.
- **Baseline shift:** failure-rate growth is the damaging shift (false positives 2.4%, 4.9%, 12.8% at
  x2, x3, x5). A volume rise alone lowers false positives (0.20% at x3) while halving volume raises them
  (2.45%).
- **Stability:** across 100 forests on fixed data the threshold stays within 0.640 to 0.665 and score
  ranks agree at 0.99, but the flagged windows overlap only 0.81 (Jaccard) and subtle-attack recall
  ranges 25% to 100%. Training size from 5 to 50 hosts barely moves the threshold.
- **Alert cap at 200 hosts (SIMULATED):** with 22 attacks and a fleet incident, the cap of 25 per run
  never loses an alert until the whole fleet misbehaves at once; below that it only delays alerts, by up
  to 4 runs. With every host affected, the service's score ordering displaces 9 of 145 flagged attacks,
  against 41 under random order and 83 under worst-case order.
- **Rules versus ML** (3 seeds, analytical): the enabled rules and ML are largely complementary; the
  three long-horizon rules (registered, disabled by default) are the only detectors that catch
  distributed attacks in this evaluation.

**Drift signals (measured; synthetic, simulated shifts only).** Four signals (PSI, KS, flag-rate ratio,
robust median shift), each judged alone, never merged. Alarm levels are the 95th (watch) and 99th
(investigate) percentiles of no-shift replicates on calibration seeds 3001-3020 (5 replicates each);
they are judged on different seeds 4001-4020 (100 no-shift replicates), on one simulated day of 20 hosts
(about 1,900 windows). Alarm levels are exceeded, not met (an earlier run that met them was discarded
and the flaw is regression-tested).
- **No-drift false alarms exceed the nominal 5%/1%.** At investigate: KS 6%, PSI on
  `distinct_destinations` 9%, `distinct_apps` 4%, `burstiness` 4%; flag-rate ratio 1%; most robust
  shifts 0%. At watch or higher, any of the 10 PSI features alarms on 55% of quiet days (robust: 11%).
  Watching many signals at once therefore needs a stricter level.
- **Gradual growth (10 seeds, 14 days):** at +5% volume per day, KS reaches investigate at median day 3.5
  and PSI on `event_count` at day 3 (10/10 seeds); the flag-rate ratio never alarmed (0/10) in any
  growth setting. The true false-positive rate fell rather than rose in these runs.
- Per-scenario detection (20 seeds each) is in `docs/ml-evaluation-v2/report.md` section 7.

All of this is synthetic. None of it is real-world accuracy, precision, recall or an operational
false-positive rate.
