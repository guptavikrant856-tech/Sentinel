# Hybrid detection and evaluation

## How the hybrid works (`backend/app/services/detectors.py`)
- **Rules** define what is suspicious: failed-attempt bursts, IP velocity, password spraying, distributed attempts, success after failures, new device, new country, impossible travel. Each has a weight (Settings).
- **ML** (Isolation Forest) gives a 0–1 rarity score for how unusual the login is against training data. It is not a probability.
- **Fusion:** score = rule points + a bounded model term (`w_ml_anomaly`, default 20). The model alone cannot reach the medium threshold (30), so it can only strengthen or add context to rule evidence.
- **False-positive controls** for legitimate unfamiliar logins:
  1. *Known network:* a new device on an IP range (/24) previously used from a trusted device has its new-device points reduced (`known_network_discount`, default 0.5).
  2. *Model typicality:* if the model finds the login typical (normalised < 0.15) and no failure or impossible-travel signal fired, new-device/new-country points are reduced (`ml_typical_discount`, default 0.3).
  Neither touches failure patterns or impossible travel.

## How it is evaluated (`python backend/evaluate.py`)
Labelled synthetic histories (40 users × 28 days × 3 seeds) containing normal use, typos, travel, VPNs, new devices and seven attack campaign types. Chronological split: model fitted on days 0–13 without labels, thresholds chosen on days 14–20, results reported on days 21–27. Metrics: precision, recall, F1 (Wilson 95% CIs), false alerts per 1,000 legitimate logins, false-positive rate on legitimate-but-unfamiliar logins, campaign recall, time to detect, and per-decision latency. Four detectors are compared: rules only, ML only, hybrid (additive), hybrid + false-positive controls. Full numbers: `EVALUATION_RESULTS.md`; the Evaluation page shows them with threshold sweeps.

## Limits you should state in a report
Synthetic data, so absolute numbers do not transfer to real traffic; attacks are ~18% of events (far above reality, which inflates precision); the unfamiliar-legitimate sample is small (43 test logins); the attack generator was written by the same author as the rules, so rules are favoured on those attack types.
