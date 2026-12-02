# 0013. Long-horizon authentication rules

- Status: Accepted (experimental, ships disabled)
- Date: 2026-12-01

## Context

The original rules group by one source IP or one account inside a window of minutes to an hour.
Attacks that are slow (a few attempts an hour), spread across accounts (password spraying) or
spread across source IPs (distributed brute force) never reach those thresholds. The Day 10
benign baseline and the synthetic attack evaluation (`app/modules/detection/benchmark.py`,
`attack_eval.py`) are the measurements behind this decision. Both are synthetic.

## Decision

Add three **additive** rules; no existing rule, parameter or global limit changes.

| Rule | Pattern | MITRE |
|---|---|---|
| `auth.slow_brute_force` | sustained failures from one IP across many hours | T1110 |
| `auth.password_spray` | one IP, many accounts, few attempts each | T1110.003 |
| `auth.distributed_brute_force` | one account, many IPs, no dominant IP | T1110 (not T1110.004: reuse of stolen credentials cannot be shown by authentication events) |

- **Disabled by default** (`Rule.enabled_by_default = False`). An admin enables them through the
  existing rule configuration API after reviewing the benign baseline. Thresholds are
  experimental starting points and are not tuned to the synthetic scenarios.
- **Horizon** 24h by default, 1h to 7 days per rule (`HorizonSeconds`). `WindowSeconds` (cap 24h)
  and the original rules are unchanged. Seven days is opt-in and has not been measured.
- **Event time.** Windows use `event.timestamp`; `now` only anchors the horizon.
- **Success is context, not severity.** A successful login from the same sources is reported in
  the alert text and `details` but never changes severity and is not treated as compromise.
- **Gateway guard.** Each rule requires failures to be at least `min_failure_share` (20%) of the
  entity's authentications, so busy shared gateways, NAT egress and shared service accounts are
  skipped. Trade-off: an attacker hiding behind a busy shared IP or account is missed.

### Bounded and honest

- Dedicated scan `EventsRepository.stream_auth_horizon`: authentication successes and failures
  only, minimal projection, streamed, with its own cap `SOC_DETECTION_SLOW_MAX_EVENTS`
  (default 200,000, maximum 500,000).
- **A truncated scan is not evaluated.** Partial history distorts distinct-entity counts and
  ratios, so the three rules are skipped and listed in `RunSummary.rules_skipped` with the reason
  `scan_truncated`, the span and the cap.
- Compact aggregation: counters, a bitmask of active hours and a running burst maximum per
  entity; evidence ids are collected in a second pass for qualifying entities only.
- Hard caps: 50,000 distinct entities per evaluation (exceeding it raises `RuleSkipped` with
  reason `entity_cap_exceeded`, reported, no alerts) and 1,000 tracked accounts per IP or IPs per
  account (overflow is flagged `*_capped` in `details` and phrased "at least N").
- Evaluation runs in a worker thread (pure CPU) so it does not block the event loop.
- Deduplication, merging and closed-alert suppression use the existing `persist_detection`; an
  attack continuing across UTC midnight is one alert (integration-tested).

## Limitations

- Batch 2 late-event recovery (`ingested_at`) is capped at `SOC_DETECTION_LATE_MAX_AGE_SECONDS`
  (default 24h) and is **not used** by these rules, even with a 7-day horizon: they already scan
  the whole horizon by event time, so a late event stamped inside the horizon is seen, but an
  event stamped before the horizon is never recovered.
- The burst guard uses fixed 5-minute buckets, so a burst straddling a boundary can be split.
- Spraying and distributed detection need `metadata.username`; events without it are ignored.
- Attacks slower than the thresholds (for example one failure an hour, 20 failures a day), distributed
  attacks with fewer than 8 IPs or 20 failures, and attacks behind busy gateways are missed by design.
- ML anomaly scoring does not see across windows either.

## Appendix: Batch 3 observations (recorded at the owner's request, 2026-12-02)

These are findings from the synthetic benign baseline and attack evaluation
(`app/modules/detection/benchmark.py`, `attack_eval.py`). They are **synthetic**: simulated
traffic written by the project's authors, not real networks.

1. **Severity tiers accepted.** `auth.slow_brute_force`: 30 to 99 failures Medium, 100 or more High,
   no Critical tier for now. Calibration is to be revisited with real operational evidence. All three
   new rules stay **disabled by default**.
2. **Two benign detections are kept, not tuned away.** On the expanded benign corpus the only alerts
   from the new rules are `auth.slow_brute_force` on two simulated *misconfigured probes* (a monitor
   retrying a stale credential every 12 to 18 minutes, all day; about 95 failures each, Medium). They are
   benign in the corpus because nothing malicious is happening, but they match the rule exactly and an
   analyst may still want them flagged. `auth.password_spray` and `auth.distributed_brute_force` raised
   no benign alerts, including against an 80-account NAT and a shared service account used from 12 hosts.
3. **Existing-rule noise, recorded as a separate investigation (rule not modified).** The same corpus
   makes the *existing* `auth.multiple_source_ips` fire **170 times** on `svc-batch`, a shared service
   account that logs in from 12 hosts (alongside 91 alerts from aggressively roaming users). This is
   existing behaviour exposed by a new corpus case; it was not changed in Batch 3 and should be
   investigated on its own (for example, service accounts versus interactive accounts).
4. **Scalability concern for future profiling.** With 200,000 authentication events and every rule
   enabled, a full detection run took about **69 seconds** with a peak of about **895 MB** RSS on the
   development machine. Most of that came from the original rules' own scans (each capped at 100,000
   events and truncated), not from the new rules: an isolated long-horizon run over the same 200,000
   events took about 4.9 seconds and added roughly 100 MB. This has not been profiled further.
5. **Synthetic caveats that must travel with every figure.**
   - Recall figures (for example 100% on the slow, spray and distributed scenarios) come from scenario
     ranges that sit above the shipped thresholds. They show the rules work as written, not that they
     will catch real attackers. Nothing was tuned to reach a recall target.
   - Three scenarios were designed to be missed and are: about one failure an hour, fewer than 8
     distributed IPs, and a spray hidden behind a busy gateway.
   - None of this is real-world accuracy, precision, recall or an operational false-positive rate.
