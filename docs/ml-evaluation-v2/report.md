# ML evaluation v2: final report (SYNTHETIC)

> SYNTHETIC evaluation. All traffic, attacks, shifts and incidents were written by this project's authors and scored by the unchanged production model fitted in memory. Nothing here is a real-world accuracy, precision, recall or false-positive rate.

**Not supported by this evaluation:** real-world detection accuracy, precision or recall; operational false-positive rates or analyst workload on a real network; any statement that a scenario here resembles a real attack campaign; performance after real baseline drift (shift experiments are simulations).

Scope: the existing Isolation Forest, features, thresholds and services are unchanged. Models are fitted in memory only; nothing is registered, activated or retrained, and nothing writes to a database or the network.

## 1. v1 versus v2

v1 reproduction: headline figures match the documented ones = True; seeds 1-10 sweep matches = True.

|  | v1 (documented protocol) | v2 (arm B, 10 seeds) |
|---|---|---|
| typical benign false-positive rate | 1.04% (0.61%-1.50%) | 0.92% (0.60%-1.19%) |
| attack prevalence of the set | 2.3% | 21.2% |
| precision at that prevalence | 74.0% | 87.8% |
| precision projected to 1% prevalence | 54.8% | 23.9% |
| precision projected to 0.1% prevalence | 10.7% | 3.2% |
| recall | 92.5% | 24.3% (all windows, unscored = miss) |

v1 and v2 agree where the scenarios overlap (burst families are detected). v2's lower overall numbers are a harder, broader test, not a worse model: the model and threshold are the same. v1's precision is quoted at its own 2.3% attack prevalence.

| scenario | v1 recall | v2 window recall (same scenario) |
|---|---|---|
| brute_force | 100.0% | 100.0% |
| password_spray | 100.0% | 100.0% |
| denied_scan | 100.0% | 100.0% |
| volume_burst | 100.0% | 100.0% |
| low_and_slow | 50.0% | 62.8% |

## 2. Per-scenario results (arm B, window recall, 10 seeds x 4 attacks per cell)

Window recall counts windows too small to score as misses. 'Attack recall' is shown with what chance alone would give, because an attack spanning many windows is 'detected' by any one false positive.

| family | level | window recall | attack recall (attributable) | by chance alone | never scored | ROC AUC |
|---|---|---|---|---|---|---|
| brute_force | 0.25x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| brute_force | 0.5x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| brute_force | 1x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| brute_force | 2x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| brute_force | 4x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| password_spray | 0.25x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| password_spray | 0.5x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| password_spray | 1x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| password_spray | 2x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| password_spray | 4x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| denied_scan | 0.25x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| denied_scan | 0.5x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| denied_scan | 1x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| denied_scan | 2x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| denied_scan | 4x | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| volume_burst | 0.25x | 97.5% | 97.5% | 0.9% | 0.0% | 0.997 |
| volume_burst | 0.5x | 100.0% | 100.0% | 0.9% | 0.0% | 0.997 |
| volume_burst | 1x | 100.0% | 100.0% | 0.9% | 0.0% | 0.997 |
| volume_burst | 2x | 100.0% | 100.0% | 0.9% | 0.0% | 0.997 |
| volume_burst | 4x | 100.0% | 100.0% | 0.9% | 0.0% | 0.997 |
| subtle_blend | 0.0 | 100.0% | 100.0% | 0.9% | 0.0% | 1.000 |
| subtle_blend | 0.25 | 100.0% | 100.0% | 0.9% | 0.0% | 0.999 |
| subtle_blend | 0.5 | 100.0% | 100.0% | 0.9% | 0.0% | 0.999 |
| subtle_blend | 0.75 | 65.0% | 65.0% | 0.9% | 0.0% | 0.980 |
| low_and_slow_multiwindow | 2 | 0.0% | 0.0% | 0.0% | 100.0% | n/a |
| low_and_slow_multiwindow | 5 | 46.6% | 100.0% | 45.6% | 30.9% | 0.971 |
| low_and_slow_multiwindow | 10 | 62.8% | 100.0% | 58.3% | 0.3% | 0.973 |
| low_and_slow_multiwindow | 20 | 69.8% | 100.0% | 58.4% | 0.0% | 0.986 |
| compromised_host | 5% | 10.0% | 2.5% | 0.9% | 7.5% | 0.846 |
| compromised_host | 20% | 2.5% | 2.5% | 0.9% | 7.5% | 0.940 |
| compromised_host | 50% | 75.0% | 72.5% | 0.9% | 7.5% | 0.994 |
| compromised_host | 100% | 100.0% | 97.5% | 0.9% | 0.0% | 0.999 |
| mixed_campaign | 0.5x | 100.0% | 100.0% | 1.8% | 0.0% | 1.000 |
| mixed_campaign | 1x | 100.0% | 100.0% | 1.8% | 0.0% | 1.000 |
| mixed_campaign | 2x | 100.0% | 100.0% | 1.8% | 0.0% | 1.000 |
| nat_dilution (gap) | 1:1 | 100.0% | 100.0% | 0.9% | 0.0% | 0.998 |
| nat_dilution (gap) | 1:10 | 2.5% | 2.5% | 0.9% | 0.0% | 0.980 |
| nat_dilution (gap) | 1:50 | 0.0% | 0.0% | 0.9% | 0.0% | 0.968 |
| distributed (gap) | 10 | 0.0% | 0.0% | 0.0% | 100.0% | n/a |
| distributed (gap) | 30 | 0.0% | 0.0% | 0.0% | 100.0% | n/a |
| distributed (gap) | 100 | 0.0% | 0.0% | 0.0% | 100.0% | n/a |
| shared_account_low_rate (gap) | 1 | 3.9% | 90.0% | 90.8% | 6.2% | 0.796 |
| shared_account_low_rate (gap) | 3 | 16.2% | 100.0% | 91.8% | 2.5% | 0.926 |
| shared_account_low_rate (gap) | 6 | 34.2% | 100.0% | 92.2% | 0.0% | 0.974 |

## 3. False positives

Typical benign false-positive rate: 0.92% (0.60%-1.19%) (arm B), 1.03% (0.73%-1.32%) (arm C, with hard benign traffic).

| benign category (arm C) | false-positive rate | flagged / scored (all seeds) |
|---|---|---|
| chatty_collector | 0.00% | 0/29 |
| deployment_burst | 0.00% | 0/35 |
| monday_login_surge | 0.00% | 0/31 |
| nat_gateway | 0.27% | 5/1868 |
| new_population | 0.27% | 5/1827 |
| retry_storm | 100.00% | 30/30 |
| typical | 0.92% | 230/24971 |
| vuln_scan | 100.00% | 27/27 |

Production-like replay (alert cap, merging, one-hour re-score): benign alerts per 100 host-days 65.0 (30.0-95.0) (arm B), 79.7 (50.0-102.9) (arm C).

## 4. Structural blind spots (measured)

| blind spot | what happens |
|---|---|
| distributed attack (10-100 IPs, 1-3 events each) | per-IP windows hold too few events to be scored at all: every window is a miss, at every level |
| NAT dilution beyond 1:1 | recall collapses between 1:1 and 1:10 legitimate events per attack event |
| 2 events per window over a day | windows below the 5-event minimum are never scored |
| small attack share on a busy host | compromised-host recall is 10% at a 5% share, 2.5% at 20% |
| shared account across hosts | weak signal only; the model has no per-account view |
| benign look-alikes | retry storms and vulnerability scans are flagged every time |

`high_severity_ratio` is constant 0 in every benign training set, so the forest can never split on it: giving attack events High severity changes nothing (arm B_as_v1 is identical to arm B).

## 5. Stability and sensitivity

**Model seed** (same data, 20 forests x 5 data worlds = 100 fits): threshold 0.6485 (0.6395-0.6648); rank correlation with the shipped seed 0.9944 (0.9900-0.9969); overlap of flagged windows (Jaccard) 0.807 (0.587-0.902); false-positive rate 0.94% (0.41%-1.77%).

**Data seed** (20 simulated worlds): typical false-positive rate 1.02% (0.53%-1.54%); threshold 0.6478 (0.6339-0.6625).

**Training size**
| training data | windows | threshold | false-positive rate | subtle_blend 0.75 | compromised 50% |
|---|---|---|---|---|---|
| 5 hosts x 1 day | 421 | 0.6487 (0.6321-0.6713) | 1.12% (0.30%-2.08%) | 67.5% | 80.0% |
| 10 hosts x 1 day | 844 | 0.6486 (0.6351-0.6800) | 1.08% (0.29%-1.78%) | 62.5% | 86.2% |
| 20 hosts x 6 hours | 348 | 0.6475 (0.6212-0.6725) | 0.93% (0.18%-2.12%) | 73.8% | 85.0% |
| 20 hosts x 12 hours | 808 | 0.6501 (0.6357-0.6624) | 0.88% (0.24%-1.59%) | 72.5% | 82.5% |
| 20 hosts x 1 day (shipped protocol) | 1684 | 0.6478 (0.6339-0.6625) | 1.02% (0.53%-1.54%) | 70.0% | 86.2% |
| 20 hosts x 2 days | 3375 | 0.6477 (0.6391-0.6578) | 1.09% (0.59%-1.54%) | 72.5% | 86.2% |
| 20 hosts x 4 days | 6747 | 0.6486 (0.6410-0.6573) | 1.05% (0.59%-1.48%) | 75.0% | 85.0% |
| 50 hosts x 1 day | 4212 | 0.6484 (0.6418-0.6558) | 1.04% (0.53%-1.48%) | 71.2% | 85.0% |

**Training contamination** (attack windows hidden in the training data)
| nominal | actual share | threshold | false-positive rate | brute_force 1x | subtle_blend 0.75 | low_and_slow 10 |
|---|---|---|---|---|---|---|
| 0% | 0.0% (0.0%-0.0%) | 0.6478 (0.6339-0.6625) | 1.02% (0.53%-1.54%) | 100.0% | 70.0% | 64.9% |
| 2% | 2.3% (2.3%-2.3%) | 0.7495 (0.7364-0.7562) | 0.00% (0.00%-0.00%) | 0.0% | 0.0% | 0.0% |
| 10% | 10.2% (10.2%-10.3%) | 0.6694 (0.6636-0.6796) | 0.03% (0.00%-0.06%) | 0.0% | 0.0% | 1.4% |

**Baseline shift** (frozen model, never retrained)
| shift | magnitude | false-positive rate | brute_force 1x | subtle_blend 0.5 | compromised 50% |
|---|---|---|---|---|---|
| none | unshifted | 1.01% (0.53%-1.55%) | 100.0% | 100.0% | 86.2% |
| volume | x0.5 | 2.45% (1.36%-3.68%) | 100.0% | 100.0% | 68.8% |
| volume | x1.5 | 0.61% (0.23%-1.07%) | 100.0% | 100.0% | 87.5% |
| volume | x3 | 0.20% (0.05%-0.44%) | 100.0% | 100.0% | 95.0% |
| failure_rate | x2 | 2.38% (1.07%-3.10%) | 100.0% | 100.0% | 86.2% |
| failure_rate | x3 | 4.88% (2.14%-7.30%) | 100.0% | 100.0% | 86.2% |
| failure_rate | x5 | 12.81% (6.33%-20.27%) | 100.0% | 100.0% | 86.2% |
| daily_rhythm | peak +3h | 1.01% (0.53%-1.76%) | 100.0% | 100.0% | 77.5% |
| daily_rhythm | peak +6h | 1.22% (0.67%-2.07%) | 100.0% | 100.0% | 81.2% |
| daily_rhythm | peak +12h | 1.41% (0.77%-2.43%) | 100.0% | 100.0% | 83.8% |
| new_host_population | 25% of hosts | 0.86% (0.41%-1.23%) | 100.0% | 100.0% | 91.2% |
| new_host_population | 50% of hosts | 0.75% (0.40%-1.20%) | 100.0% | 100.0% | 90.0% |
| new_host_population | 100% of hosts | 0.35% (0.11%-0.71%) | 100.0% | 100.0% | 95.0% |

**Feature ablation** (feature removed; change against the full model)
| feature removed | seeds where constant in training | false-positive-rate change | subtle_blend 0.75 recall change |
|---|---|---|---|
| event_count | 0 | 0.07% (-0.18%-0.48%) | -1.2% (-50.0%-50.0%) |
| failure_ratio | 0 | 0.05% (-0.29%-0.54%) | -61.3% (-100.0%--25.0%) |
| denied_ratio | 0 | 0.00% (-0.48%-0.54%) | 20.0% (0.0%-75.0%) |
| success_ratio | 0 | 0.04% (-0.47%-0.48%) | -47.5% (-100.0%-0.0%) |
| distinct_users | 0 | 0.04% (-0.18%-0.30%) | 8.8% (0.0%-25.0%) |
| distinct_destinations | 0 | 0.01% (-0.36%-0.42%) | 0.0% (-25.0%-50.0%) |
| distinct_apps | 0 | -0.01% (-0.30%-0.30%) | -13.8% (-50.0%-25.0%) |
| distinct_actions | 0 | 0.01% (-0.36%-0.41%) | 3.8% (-25.0%-50.0%) |
| burstiness | 0 | 0.04% (-0.42%-0.54%) | 13.8% (0.0%-75.0%) |
| high_severity_ratio | 20 | 0.00% (0.00%-0.00%) | 0.0% (0.0%-0.0%) |

Effective features (not constant in training): event_count, failure_ratio, denied_ratio, success_ratio, distinct_users, distinct_destinations, distinct_apps, distinct_actions, burstiness.

## 6. Alert cap at 200 hosts (SIMULATED scalability experiment)

Cap 25 new alerts per run; a benign fleet incident competes with 22 attacks in the same window. Counterfactual orderings are analysis only.

| scenario | new alerts wanted in one run (mean, range) | runs the cap bound | attacks displaced (service order) | (random order) | (worst-case order) | max attack delay, runs (service) | (worst case) |
|---|---|---|---|---|---|---|---|
| no incident, attacks at random times | 10.8 (8.0-12.0) | 0.00 (0.00-0.00) | 0/141 | 0/141 | 0/141 | 0 | 0 |
| credential outage on 10% of hosts, attacks at the same time | 34.6 (31.0-38.0) | 1.00 (1.00-1.00) | 0/144 | 0/144 | 0/144 | 1 | 1 |
| credential outage on 25% of hosts, attacks at the same time | 63.6 (61.0-66.0) | 2.00 (2.00-2.00) | 0/144 | 0/144 | 0/144 | 2 | 2 |
| credential outage on 50% of hosts, attacks at the same time | 112.8 (108.0-116.0) | 4.00 (4.00-4.00) | 0/144 | 0/144 | 0/144 | 4 | 4 |
| credential outage on 100% of hosts, attacks at the same time | 209.9 (203.0-214.0) | 5.00 (5.00-5.00) | 9/145 | 41/145 | 83/145 | 4 | 4 |
| credential outage on 25% of hosts, attacks at random times | 49.8 (47.0-52.0) | 1.62 (1.00-2.00) | 0/141 | 0/141 | 0/141 | 2 | 2 |
| credential outage on 25% of hosts, attack events as in v1 (severity ablation) | 63.6 (61.0-66.0) | 2.00 (2.00-2.00) | 0/144 | 0/144 | 0/144 | 2 | 2 |

## 7. Drift signals (reported independently; no combined score)

Alarm levels come from 100 no-shift replicates (seeds 3001-3020) and were judged on different seeds (4001-4020, 100 replicates).

**False alarms without drift** (per signal, each judged alone)
| signal | watch or higher | investigate |
|---|---|---|
| ks | 10.0% | 6.0% |
| flag_rate_ratio | 10.0% | 1.0% |
| psi:event_count | 13.0% | 0.0% |
| psi:failure_ratio | 3.0% | 1.0% |
| psi:denied_ratio | 8.0% | 1.0% |
| psi:success_ratio | 0.0% | 0.0% |
| psi:distinct_users | 3.0% | 0.0% |
| psi:distinct_destinations | 18.0% | 9.0% |
| psi:distinct_apps | 10.0% | 4.0% |
| psi:distinct_actions | 12.0% | 3.0% |
| psi:burstiness | 10.0% | 4.0% |
| psi:high_severity_ratio | 0.0% | 0.0% |
| robust:event_count | 0.0% | 0.0% |
| robust:failure_ratio | 0.0% | 0.0% |
| robust:denied_ratio | 0.0% | 0.0% |
| robust:success_ratio | 11.0% | 0.0% |
| robust:distinct_users | 0.0% | 0.0% |
| robust:distinct_destinations | 0.0% | 0.0% |
| robust:distinct_apps | 0.0% | 0.0% |
| robust:distinct_actions | 0.0% | 0.0% |
| robust:burstiness | 0.0% | 0.0% |
| robust:high_severity_ratio | 0.0% | 0.0% |

Any of the 10 PSI features at watch or higher: 55.0%; any of the 10 robust shifts: 11.0% (shown separately; never merged into a score).

**Detection by scenario** (signals at *investigate* in at least half of the 20 runs)
| scenario | what it really is | true false-positive rate | signals alarming |
|---|---|---|---|
| volume: x0.5 | benign behaviour shift | 2.45% (1.62%-4.36%) | flag_rate_ratio, ks, psi:burstiness, psi:denied_ratio, psi:distinct_actions, psi:distinct_apps, psi:distinct_destinations, psi:distinct_users, psi:event_count, psi:failure_ratio, psi:success_ratio, robust:burstiness, robust:event_count |
| volume: x1.5 | benign behaviour shift | 0.50% (0.22%-1.17%) | ks, psi:burstiness, psi:denied_ratio, psi:distinct_actions, psi:distinct_destinations, psi:distinct_users, psi:event_count, psi:failure_ratio, psi:success_ratio, robust:burstiness, robust:event_count |
| volume: x3 | benign behaviour shift | 0.18% (0.00%-0.44%) | ks, psi:burstiness, psi:denied_ratio, psi:distinct_actions, psi:distinct_apps, psi:distinct_destinations, psi:distinct_users, psi:event_count, psi:failure_ratio, psi:success_ratio, robust:burstiness, robust:event_count, robust:failure_ratio, robust:success_ratio |
| failure_rate: x2 | benign behaviour shift | 2.20% (1.61%-3.09%) | flag_rate_ratio, ks, psi:failure_ratio, psi:success_ratio, robust:failure_ratio, robust:success_ratio |
| failure_rate: x3 | benign behaviour shift | 4.23% (2.79%-6.72%) | flag_rate_ratio, ks, psi:failure_ratio, psi:success_ratio, robust:failure_ratio, robust:success_ratio |
| failure_rate: x5 | benign behaviour shift | 10.25% (7.04%-21.22%) | flag_rate_ratio, ks, psi:distinct_actions, psi:failure_ratio, psi:success_ratio, robust:failure_ratio, robust:success_ratio |
| daily_rhythm: peak +3h | benign behaviour shift | 0.97% (0.53%-1.63%) | none |
| daily_rhythm: peak +6h | benign behaviour shift | 1.13% (0.61%-1.64%) | none |
| daily_rhythm: peak +12h | benign behaviour shift | 1.18% (0.64%-1.84%) | psi:distinct_apps, psi:distinct_destinations, psi:event_count, psi:failure_ratio, robust:burstiness, robust:event_count |
| new_host_population: 25% of hosts | benign behaviour shift | 0.77% (0.41%-1.45%) | ks, psi:burstiness, psi:denied_ratio, psi:distinct_actions, psi:distinct_destinations, psi:distinct_users, psi:event_count, psi:failure_ratio, psi:success_ratio, robust:burstiness, robust:distinct_users, robust:event_count |
| new_host_population: 50% of hosts | benign behaviour shift | 0.64% (0.29%-1.08%) | ks, psi:burstiness, psi:denied_ratio, psi:distinct_actions, psi:distinct_apps, psi:distinct_destinations, psi:distinct_users, psi:event_count, psi:failure_ratio, psi:success_ratio, robust:burstiness, robust:distinct_users, robust:event_count |
| new_host_population: 100% of hosts | benign behaviour shift | 0.23% (0.05%-0.49%) | ks, psi:burstiness, psi:denied_ratio, psi:distinct_actions, psi:distinct_apps, psi:distinct_destinations, psi:distinct_users, psi:event_count, psi:failure_ratio, psi:success_ratio, robust:burstiness, robust:denied_ratio, robust:distinct_actions, robust:distinct_destinations, robust:distinct_users, robust:event_count |
| deployment burst on 25% of hosts | benign fleet event | 0.98% (0.54%-1.54%) | psi:distinct_apps, psi:distinct_destinations |
| deployment burst on 50% of hosts | benign fleet event | 0.98% (0.54%-1.54%) | psi:distinct_apps, psi:distinct_destinations |
| deployment burst on 100% of hosts | benign fleet event | 0.98% (0.54%-1.54%) | psi:distinct_apps, psi:distinct_destinations, psi:failure_ratio |
| credential outage on 10% of hosts | benign fleet event | 1.09% (0.60%-1.66%) | none |
| credential outage on 25% of hosts | benign fleet event | 1.25% (0.72%-1.84%) | none |
| attacks: 11 attackers in the day | malicious activity (no baseline change) | 1.00% (0.41%-1.85%) | flag_rate_ratio, ks, psi:distinct_destinations, psi:distinct_users, psi:failure_ratio, psi:success_ratio, robust:distinct_users, robust:failure_ratio, robust:success_ratio |
| attacks: 33 attackers in the day | malicious activity (no baseline change) | 1.09% (0.51%-2.11%) | flag_rate_ratio, ks, psi:denied_ratio, psi:distinct_apps, psi:distinct_destinations, psi:distinct_users, psi:event_count, psi:failure_ratio, psi:success_ratio, robust:distinct_users, robust:failure_ratio, robust:success_ratio |

**Gradual drift**: median day each signal first reached *investigate* (seeds detecting / seeds), and the day the true false-positive rate first doubled
| growth | FPR doubled | ks | flag_rate_ratio | psi:event_count | robust:event_count |
|---|---|---|---|---|---|
| +5% volume per day | day 1 (1/10) | day 3.5 (10/10) | never (0/10) | day 3 (10/10) | day 3 (10/10) |
| +10% volume per day | day 1.5 (2/10) | day 3 (10/10) | never (0/10) | day 2 (10/10) | day 2 (10/10) |
| +20% volume per day | day 2 (2/10) | day 2 (10/10) | never (0/10) | day 2 (10/10) | day 2 (10/10) |

## 8. Coverage: rules versus ML (3 seeds, analytical)

Share of attacks alerted by each detector kind. 'rules_enabled_by_default' is the original rules as shipped; 'rules_disabled_by_default_analytical' are the three long-horizon rules, registered but OFF by default, evaluated here for analysis only; 'ml_advisory' is the model (off unless ml_enabled is set). Rules were evaluated once over the 24h evaluation period. Alerts also present without the attack are not credited to it.

| family | level | enabled rules | ML (advisory) | enabled rules or ML | disabled long-horizon rules (analytical) | nothing |
|---|---|---|---|---|---|---|
| brute_force | 0.25x | 100% | 100% | 100% | 0% | 0% |
| brute_force | 0.5x | 100% | 100% | 100% | 0% | 0% |
| brute_force | 1x | 100% | 100% | 100% | 0% | 0% |
| brute_force | 2x | 100% | 100% | 100% | 0% | 0% |
| brute_force | 4x | 100% | 100% | 100% | 0% | 0% |
| password_spray | 0.25x | 100% | 100% | 100% | 100% | 0% |
| password_spray | 0.5x | 100% | 100% | 100% | 100% | 0% |
| password_spray | 1x | 100% | 100% | 100% | 75% | 0% |
| password_spray | 2x | 100% | 100% | 100% | 0% | 0% |
| password_spray | 4x | 100% | 100% | 100% | 0% | 0% |
| denied_scan | 0.25x | 100% | 100% | 100% | 0% | 0% |
| denied_scan | 0.5x | 100% | 100% | 100% | 0% | 0% |
| denied_scan | 1x | 100% | 100% | 100% | 0% | 0% |
| denied_scan | 2x | 100% | 100% | 100% | 0% | 0% |
| denied_scan | 4x | 100% | 100% | 100% | 0% | 0% |
| volume_burst | 0.25x | 100% | 100% | 100% | 0% | 0% |
| volume_burst | 0.5x | 100% | 100% | 100% | 0% | 0% |
| volume_burst | 1x | 100% | 100% | 100% | 0% | 0% |
| volume_burst | 2x | 100% | 100% | 100% | 0% | 0% |
| volume_burst | 4x | 100% | 100% | 100% | 0% | 0% |
| subtle_blend | 0.0 | 100% | 100% | 100% | 0% | 0% |
| subtle_blend | 0.25 | 100% | 100% | 100% | 0% | 0% |
| subtle_blend | 0.5 | 100% | 100% | 100% | 0% | 0% |
| subtle_blend | 0.75 | 100% | 75% | 100% | 0% | 0% |
| low_and_slow_multiwindow | 2 | 0% | 0% | 0% | 100% | 0% |
| low_and_slow_multiwindow | 5 | 8% | 100% | 100% | 100% | 0% |
| low_and_slow_multiwindow | 10 | 92% | 100% | 100% | 100% | 0% |
| low_and_slow_multiwindow | 20 | 100% | 100% | 100% | 100% | 0% |
| compromised_host | 5% | 0% | 0% | 0% | 0% | 100% |
| compromised_host | 20% | 58% | 0% | 58% | 0% | 42% |
| compromised_host | 50% | 92% | 50% | 92% | 0% | 8% |
| compromised_host | 100% | 100% | 92% | 100% | 0% | 0% |
| mixed_campaign | 0.5x | 100% | 100% | 100% | 0% | 0% |
| mixed_campaign | 1x | 100% | 100% | 100% | 0% | 0% |
| mixed_campaign | 2x | 100% | 100% | 100% | 0% | 0% |
| nat_dilution | 1:1 | 100% | 100% | 100% | 100% | 0% |
| nat_dilution | 1:10 | 100% | 0% | 100% | 0% | 0% |
| nat_dilution | 1:50 | 100% | 0% | 100% | 0% | 0% |
| distributed | 10 | 0% | 0% | 0% | 58% | 42% |
| distributed | 30 | 0% | 0% | 0% | 100% | 0% |
| distributed | 100 | 0% | 0% | 0% | 100% | 0% |
| shared_account_low_rate | 1 | 83% | 92% | 100% | 100% | 0% |
| shared_account_low_rate | 3 | 100% | 100% | 100% | 100% | 0% |
| shared_account_low_rate | 6 | 100% | 100% | 100% | 100% | 0% |

## 9. Limitations

- Generator and model features are both authored here; burst families are easy by design.
- Per-cell samples are small (40 attacks per cell); percentiles over 10 seeds are interpolated.
- Drift alarm levels depend on the recent sample size (one day of 20 hosts) and need recalibration for another population; they are validated on simulated shifts only.
- The model groups by source IP only; fixing that needs a model change (out of scope).
- Nothing here measures real attackers, real traffic or analyst workload.
