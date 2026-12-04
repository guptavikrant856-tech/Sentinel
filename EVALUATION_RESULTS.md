# SentinelAI evaluation results

Generated 2026-12-03T09:18:18.731063Z in 110.1 s. Synthetic data; see the limitations at the end.

## Setup

- 3 independent histories × 40 users × 28 days = 11,230 login events (2,054 attacker events, 18.3% of all events; 276 attack campaigns).
- Model fitted on days 0-13 (unlabelled). Thresholds chosen on days 14-20. Everything below is measured on days 21-27: 2,896 events, 586 attacker events, 43 legitimate-but-unusual logins.

## Results as shipped (default threshold 30)

| Detector | Threshold | Precision | Recall | F1 | False alerts / 1,000 legit | Unusual-login FPR | Campaign recall | Median time to detect |
|---|---|---|---|---|---|---|---|---|
| Rule-based only | 30.0 | 91.5% | 86.0% | 88.6% | 20.3 | 34.9% (15/43) | 75.9% (60/79) | 0 s (1 events) |
| ML only (Isolation Forest) | model's own anomaly flag | 92.0% | 17.6% | 29.5% | 3.9 | 16.3% (7/43) | 49.4% (39/79) | 0 s (1 events) |
| Hybrid, additive fusion | 30.0 | 89.8% | 93.0% | 91.4% | 26.8 | 48.8% (21/43) | 81.0% (64/79) | 0 s (1 events) |
| Hybrid + false-positive controls | 30.0 | 90.8% | 92.7% | 91.7% | 23.8 | 44.2% (19/43) | 78.5% (62/79) | 0 s (1 events) |

## Results with thresholds tuned on validation (cap: 10 % false positives on unusual legitimate logins)

| Detector | Threshold | Precision | Recall | F1 | False alerts / 1,000 legit | Unusual-login FPR | Campaign recall | Median time to detect |
|---|---|---|---|---|---|---|---|---|
| Rule-based only | 50.0 | 99.1% | 58.4% | 73.5% | 1.3 | 4.7% (2/43) | 62.0% (49/79) | 27 s (5 events) |
| ML only (Isolation Forest) | 0.4 | 79.1% | 92.8% | 85.4% | 62.3 | 55.8% (24/43) | 86.1% (68/79) | 0 s (1 events) |
| Hybrid, additive fusion | 65.0 | 98.7% | 51.7% | 67.9% | 1.7 | 7.0% (3/43) | 62.0% (49/79) | 34 s (5 events) |
| Hybrid + false-positive controls | 65.0 | 99.0% | 51.5% | 67.8% | 1.3 | 4.7% (2/43) | 60.8% (48/79) | 34 s (5 events) |

## Decision latency (per login, milliseconds)

| Detector | Median | 95th percentile |
|---|---|---|
| Rule-based only | 0.006 | 0.049 |
| ML only | 15.718 | 24.046 |
| Hybrid (additive) | 15.556 | 23.961 |
| Hybrid + FP controls | 15.534 | 24.187 |

Feature extraction shared by all detectors: median 5.051 ms, 95th percentile 7.441 ms. Shared by every detector: SQL window queries and device/location lookups on an in-memory SQLite database. A networked database adds round-trip time.

## Alert rate by kind of login (test days, tuned thresholds)

| Kind | Events | Rule-based only | ML only | Hybrid (additive) | Hybrid + FP controls |
|---|---|---|---|---|---|
| brute_force (attack) | 200 | 80.0% | 99.0% | 73.5% | 73.5% |
| distributed (attack) | 97 | 67.0% | 100.0% | 53.6% | 53.6% |
| impossible_travel_attack (attack) | 19 | 100.0% | 100.0% | 100.0% | 100.0% |
| legit_new_device (legitimate) | 18 | 5.6% | 27.8% | 5.6% | 0.0% |
| legit_travel (legitimate) | 181 | 0.0% | 10.5% | 0.0% | 0.0% |
| legit_typo (legitimate) | 144 | 0.0% | 7.6% | 0.0% | 0.0% |
| legit_vpn (legitimate) | 33 | 3.0% | 51.5% | 6.1% | 6.1% |
| low_and_slow (attack) | 10 | 0.0% | 90.0% | 0.0% | 0.0% |
| normal (legitimate) | 1934 | 0.1% | 4.8% | 0.1% | 0.1% |
| spraying (attack) | 200 | 46.5% | 99.0% | 40.0% | 40.0% |
| stuffing_success (attack) | 30 | 13.3% | 53.3% | 13.3% | 13.3% |
| takeover_odd_hour (attack) | 30 | 3.3% | 23.3% | 3.3% | 0.0% |

## Threshold trade-off for the shipped hybrid (test days)

| Medium threshold | Precision | Recall | F1 | False alerts / 1,000 legit | Unusual-login FPR |
|---|---|---|---|---|---|
| 20 | 86.8% | 93.9% | 90.2% | 36.4 | 51.2% |
| 25 | 90.3% | 93.5% | 91.9% | 25.5 | 46.5% |
| 30 | 90.8% | 92.7% | 91.7% | 23.8 | 44.2% |
| 35 | 90.8% | 89.2% | 90.0% | 22.9 | 44.2% |
| 40 | 91.2% | 84.8% | 87.9% | 20.8 | 39.5% |
| 45 | 91.9% | 79.2% | 85.1% | 17.7 | 34.9% |
| 50 | 96.7% | 74.4% | 84.1% | 6.5 | 30.2% |
| 55 | 96.5% | 71.0% | 81.8% | 6.5 | 30.2% |
| 60 | 96.1% | 63.3% | 76.3% | 6.5 | 30.2% |
| 65 | 99.0% | 51.5% | 67.8% | 1.3 | 4.7% |
| 70 | 98.4% | 20.8% | 34.4% | 0.9 | 2.3% |
| 75 | 95.8% | 3.9% | 7.5% | 0.4 | 0.0% |

Lower thresholds catch more attacks but alert on more legitimate logins from new devices or places; raising the threshold trades recall for fewer false alerts. The validation-selected value sits at the strict end because the unusual-login cap is binding, so pick it only if analyst time is scarcer than missed attacks.

## Recommendation

Set `risk_medium_min` to **65** for the hybrid detector with false-positive controls. Selection rule: highest F1 on the validation days with at most 10 % of legitimate-but-unusual logins alerting; ties go to the higher threshold.

## Limitations

- All data is synthetic and generated independently of the detectors; absolute numbers say nothing about real-world accuracy.
- Legitimate-but-unusual behaviour (new devices, travel, VPNs) is over-represented so its false-positive rate can be measured; real precision would be lower.
- Attack events are a large share of this data (see attack_share). With real traffic, where attacks are rare, precision falls even if recall and false-positive rate stay the same.
- Event-level metrics count every attack event; campaign-level recall counts a campaign as caught if any of its events alerts.
- Thresholds are chosen on validation days and reported on separate test days; the model is fitted only on the earlier train days.
- Decision latency excludes feature extraction, which is shared by all detectors and reported separately.
