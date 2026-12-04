"""Metric helpers. Everything is plain numpy so it can be unit-tested on tiny arrays."""
import math
from dataclasses import dataclass
from typing import Optional

import numpy as np


def wilson(k: int, n: int, z: float = 1.96) -> Optional[list[float]]:
    """95 % Wilson score interval for a proportion; None when n == 0."""
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


@dataclass
class Arrays:
    """Parallel arrays for one pool of evaluation events."""
    label: np.ndarray       # 1 attacker, 0 legitimate
    unusual: np.ndarray     # legitimate but unfamiliar
    category: np.ndarray
    campaign: np.ndarray    # '' for legitimate events
    t: np.ndarray           # seconds
    phase: np.ndarray       # train | val | test

    def where(self, phase: str) -> np.ndarray:
        return np.flatnonzero(self.phase == phase)


def summarize(A: Arrays, idx: np.ndarray, alert: np.ndarray) -> dict:
    y, a = A.label[idx], alert[idx]
    tp = int(((a == 1) & (y == 1)).sum())
    fp = int(((a == 1) & (y == 0)).sum())
    fn = int(((a == 0) & (y == 1)).sum())
    tn = int(((a == 0) & (y == 0)).sum())
    p, r, f1 = prf(tp, fp, fn)
    legit = int((y == 0).sum())
    u_mask = (A.unusual[idx]) & (y == 0)
    n_u = int(u_mask.sum())
    u_alerts = int((a[u_mask] == 1).sum())
    fpr = fp / legit if legit else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4),
            "fpr": round(fpr, 4), "false_alerts_per_1000_legit": round(fpr * 1000, 1),
            "unusual_n": n_u, "unusual_alerts": u_alerts, "unusual_fpr": round(u_alerts / n_u, 4) if n_u else 0.0,
            "precision_ci": wilson(tp, tp + fp), "recall_ci": wilson(tp, tp + fn)}


def campaign_stats(A: Arrays, idx: np.ndarray, alert: np.ndarray) -> dict:
    """Campaign-level recall and time-to-detect. A campaign counts as detected when any of its events alerts."""
    groups: dict[str, list[int]] = {}
    for i in idx:
        if A.campaign[i]:
            groups.setdefault(str(A.campaign[i]), []).append(int(i))
    by_type: dict[str, dict] = {}
    for camp, members in groups.items():
        members.sort(key=lambda i: A.t[i])
        kind = camp.rsplit("-", 1)[0].split(":", 1)[-1]
        d = by_type.setdefault(kind, {"n": 0, "detected": 0, "ttd_s": [], "ttd_events": [], "size": []})
        d["n"] += 1
        d["size"].append(len(members))
        hit = next((p for p, i in enumerate(members) if alert[i]), None)
        if hit is not None:
            d["detected"] += 1
            d["ttd_s"].append(float(A.t[members[hit]] - A.t[members[0]]))
            d["ttd_events"].append(hit + 1)
    out, all_s, all_e, n, det = {}, [], [], 0, 0
    for kind, d in sorted(by_type.items()):
        n += d["n"]; det += d["detected"]; all_s += d["ttd_s"]; all_e += d["ttd_events"]
        out[kind] = {"n": d["n"], "detected": d["detected"], "recall": round(d["detected"] / d["n"], 4),
                     "median_ttd_s": round(float(np.median(d["ttd_s"])), 1) if d["ttd_s"] else None,
                     "median_events_to_detect": float(np.median(d["ttd_events"])) if d["ttd_events"] else None,
                     "median_size": float(np.median(d["size"]))}
    return {"campaigns": n, "detected": det, "campaign_recall": round(det / n, 4) if n else 0.0,
            "median_ttd_s": round(float(np.median(all_s)), 1) if all_s else None,
            "median_events_to_detect": float(np.median(all_e)) if all_e else None, "by_type": out}


def pick_threshold(A: Arrays, idx: np.ndarray, scores: np.ndarray, grid: list[float], max_unusual_fpr: float) -> float:
    """Highest-F1 threshold on `idx` whose false-positive rate on legitimate-but-unusual logins stays within the cap.
    Ties go to the higher threshold (fewer alerts). Falls back to plain best F1 when the cap cannot be met."""
    best, best_any = None, None
    for t in grid:
        s = summarize(A, idx, (scores >= t).astype(int))
        key = (s["f1"], t)
        if best_any is None or key > best_any[0]:
            best_any = (key, t)
        if s["unusual_fpr"] <= max_unusual_fpr and (best is None or key > best[0]):
            best = (key, t)
    return (best or best_any)[1]


def pct(values, q) -> float:
    return round(float(np.percentile(values, q)), 3) if len(values) else 0.0
