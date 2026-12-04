"""Replay labelled login histories through the real pipeline and compare four detectors.

Method (chronological, no label leakage):
  days  0-13  train : the Isolation Forest is fitted on unlabelled features (attacks included, as in real life)
  days 14-20  val   : operating thresholds are chosen here
  days 21-27  test  : everything reported in the headline tables is measured here with those thresholds
Features come from the real pipeline (real SQL window queries over an isolated in-memory database). Scores for the
four detectors are then computed from the same features:
  rule       rules only, plain settings
  ml         Isolation Forest normalised score only
  hybrid     rules + bounded model term (additive fusion, no false-positive controls)
  hybrid_fp  hybrid + known-network and model-typicality discounts (the configuration SentinelAI ships)
"""
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Callable, Optional

import numpy as np
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from ..db import Base
from ..ml import isolation
from ..models import User
from ..services import detectors
from ..services.pipeline import process_login
from ..services.settings_service import DetectionSettings
from . import dataset as ds_mod
from .metrics import Arrays, campaign_stats, pct, pick_threshold, summarize

DETECTORS = [
    ("rule", "Rule-based only"),
    ("ml", "ML only (Isolation Forest)"),
    ("hybrid", "Hybrid, additive fusion"),
    ("hybrid_fp", "Hybrid + false-positive controls"),
]
SCORE_GRID = [float(x) for x in range(5, 100, 5)]
ML_GRID = [round(x, 2) for x in np.arange(0.05, 1.0, 0.05)]
SHIPPED_SCORE_THRESHOLD = 30.0
MAX_UNUSUAL_FPR = 0.10

PLAIN = dict(known_network_discount=0.0, ml_typical_discount=0.0)


def _replay(ds: ds_mod.Dataset) -> list[dict]:
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    users = {}
    for u in ds.users:
        row = User(name=u["name"], email=u["email"], password_hash="!eval", role="user", is_demo=True)
        db.add(row)
        users[u["email"]] = row
    db.flush()
    rows = []
    for e in ds.events:
        t0 = time.perf_counter_ns()
        r = process_login(db, user=None if e.ghost else users.get(e.email), identifier=e.email, ip=e.ip, user_agent=e.ua,
                          success=e.ok, device_token=e.token, now=e.t, is_demo=True, geo=ds_mod.geo_of(e.city),
                          commit=False, use_ml=False)
        dt = time.perf_counter_ns() - t0
        day = (e.t - ds_mod.START).days
        rows.append({"features": r["features"], "label": e.label, "category": e.category, "unusual": e.unusual,
                     "campaign": e.campaign or "", "t": e.t.timestamp(), "day": day, "pipeline_ns": dt})
    db.close()
    engine.dispose()
    return rows


def _phase(day: int, days: int) -> str:
    return "train" if day < days * 0.5 else ("val" if day < days * 0.75 else "test")


def run(seeds: int = 3, users: int = 40, days: int = 28, progress: Optional[Callable[[str], None]] = None,
        max_unusual_fpr: float = MAX_UNUSUAL_FPR, latency_sample: int = 600) -> dict:
    say = progress or (lambda m: None)
    started = time.time()
    base_cfg = DetectionSettings()
    plain_cfg = DetectionSettings(**PLAIN)

    feats, meta, bundles, bundle_idx = [], [], [], []
    pipeline_ns = []
    n_attack_camps = 0
    for s in range(seeds):
        say(f"seed {s + 1}/{seeds}: generating and replaying through the pipeline")
        ds = ds_mod.generate(1000 + s, users, days)
        rows = _replay(ds)
        train = [r for r in rows if _phase(r["day"], days) == "train"]
        X = np.array([isolation.vectorize(r["features"]) for r in train], dtype=float)
        bundle = isolation.fit_bundle(X, base_cfg.ml_n_estimators, base_cfg.ml_contamination, "evaluation-train-period", seed=7 + s)
        bundles.append(bundle)
        for r in rows:
            feats.append(r["features"])
            meta.append({**r, "phase": _phase(r["day"], days), "seed": s})
            bundle_idx.append(s)
            pipeline_ns.append((r["pipeline_ns"], _phase(r["day"], days)))
        n_attack_camps += len({r["campaign"] for r in rows if r["campaign"]})

    n = len(feats)
    say("scoring with the four detectors")
    ml_norm = np.zeros(n)
    ml_flag = np.zeros(n, dtype=bool)
    for s, bundle in enumerate(bundles):
        ids = [i for i in range(n) if bundle_idx[i] == s]
        norm, flag = isolation.predict_batch([feats[i] for i in ids], bundle)
        ml_norm[ids], ml_flag[ids] = norm, flag
    rule = np.array([detectors.rule_based(f, plain_cfg)["score"] for f in feats], dtype=float)
    hyb = np.array([detectors.score_login(f, float(ml_norm[i]), plain_cfg)["score"] for i, f in enumerate(feats)], dtype=float)
    hyb_fp = np.array([detectors.score_login(f, float(ml_norm[i]), base_cfg)["score"] for i, f in enumerate(feats)], dtype=float)

    A = Arrays(label=np.array([m["label"] for m in meta]), unusual=np.array([m["unusual"] for m in meta]),
               category=np.array([m["category"] for m in meta]),
               campaign=np.array([f"{m['seed']}:{m['campaign']}" if m["campaign"] else "" for m in meta]),
               t=np.array([m["t"] for m in meta]), phase=np.array([m["phase"] for m in meta]))
    val, test = A.where("val"), A.where("test")
    scores = {"rule": rule, "ml": ml_norm, "hybrid": hyb, "hybrid_fp": hyb_fp}
    grids = {"rule": SCORE_GRID, "ml": ML_GRID, "hybrid": SCORE_GRID, "hybrid_fp": SCORE_GRID}

    def alert(key: str, thr: float) -> np.ndarray:
        return (scores[key] >= thr).astype(int)

    def row_for(key: str, label: str, thr, al: np.ndarray, op: str) -> dict:
        d = {"key": key, "label": label, "operating_point": op, "threshold": thr}
        d.update(summarize(A, test, al))
        d.update({k: v for k, v in campaign_stats(A, test, al).items() if k != "by_type"})
        return d

    shipped, tuned, sweeps_val, sweeps_test, by_cat, by_type, chosen = [], [], {}, {}, {}, {}, {}
    for key, label in DETECTORS:
        if key == "ml":
            shipped.append(row_for(key, label, "model's own anomaly flag", ml_flag.astype(int), "as shipped"))
        else:
            shipped.append(row_for(key, label, SHIPPED_SCORE_THRESHOLD, alert(key, SHIPPED_SCORE_THRESHOLD), "as shipped"))
        thr = pick_threshold(A, val, scores[key], grids[key], max_unusual_fpr)
        chosen[key] = thr
        al = alert(key, thr)
        tuned.append(row_for(key, label, thr, al, "tuned on validation"))
        sweeps_val[key] = [{"t": t, **{k: v for k, v in summarize(A, val, alert(key, t)).items()
                                       if k in ("precision", "recall", "f1", "fpr", "unusual_fpr")}} for t in grids[key]]
        sweeps_test[key] = [{"t": t, **{k: v for k, v in summarize(A, test, alert(key, t)).items()
                                        if k in ("precision", "recall", "f1", "fpr", "unusual_fpr")}} for t in grids[key]]
        cats = {}
        for c in sorted(set(A.category[test])):
            m = test[A.category[test] == c]
            cats[c] = {"n": int(len(m)), "alert_rate": round(float(al[m].mean()), 4), "label": int(A.label[m][0])}
        by_cat[key] = cats
        by_type[key] = campaign_stats(A, test, al)["by_type"]

    say("measuring decision latency")
    rng = np.random.default_rng(0)
    pool = [i for i in test.tolist()]
    sample = list(rng.choice(pool, size=min(latency_sample, len(pool)), replace=False)) if pool else []
    lat = {k: [] for k in ("rule", "ml", "hybrid", "hybrid_fp")}
    for warm in (True, False):
        for i in sample:
            f, b = feats[i], bundles[bundle_idx[i]]
            t0 = time.perf_counter_ns(); detectors.rule_based(f, plain_cfg); t1 = time.perf_counter_ns()
            m = isolation.predict(f, b); t2 = time.perf_counter_ns()
            m2 = isolation.predict(f, b); detectors.score_login(f, m2["normalized"], plain_cfg); t3 = time.perf_counter_ns()
            m3 = isolation.predict(f, b); detectors.score_login(f, m3["normalized"], base_cfg); t4 = time.perf_counter_ns()
            if not warm:
                lat["rule"].append((t1 - t0) / 1e6); lat["ml"].append((t2 - t1) / 1e6)
                lat["hybrid"].append((t3 - t2) / 1e6); lat["hybrid_fp"].append((t4 - t3) / 1e6)
    latency = {k: {"median_ms": pct(v, 50), "p95_ms": pct(v, 95), "n": len(v)} for k, v in lat.items()}
    fe = [ns / 1e6 for ns, ph in pipeline_ns if ph == "test"]
    latency["feature_extraction"] = {"median_ms": pct(fe, 50), "p95_ms": pct(fe, 95), "n": len(fe),
                                     "note": "Shared by every detector: SQL window queries and device/location lookups on an in-memory SQLite database. A networked database adds round-trip time."}

    cats_all = Counter(A.category.tolist())
    phases = Counter(A.phase.tolist())
    n_unusual = int((A.unusual & (A.label == 0)).sum())
    rec_thr = chosen["hybrid_fp"]
    return {
        "generated_at": datetime.now(timezone.utc).replace(tzinfo=None).isoformat() + "Z",
        "runtime_s": round(time.time() - started, 1),
        "config": {"seeds": seeds, "users_per_seed": users, "days": days, "train_days": f"0-{int(days * .5) - 1}",
                   "val_days": f"{int(days * .5)}-{int(days * .75) - 1}", "test_days": f"{int(days * .75)}-{days - 1}",
                   "max_unusual_fpr": max_unusual_fpr, "shipped_threshold": SHIPPED_SCORE_THRESHOLD,
                   "ml_trees": base_cfg.ml_n_estimators, "ml_contamination": base_cfg.ml_contamination,
                   "known_network_discount": base_cfg.known_network_discount, "ml_typical_discount": base_cfg.ml_typical_discount},
        "dataset": {"events": n, "attack_events": int(A.label.sum()), "attack_share": round(float(A.label.mean()), 4),
                    "legitimate_events": int((A.label == 0).sum()), "legitimate_unusual_events": n_unusual,
                    "campaigns": n_attack_camps, "phases": dict(phases), "categories": dict(sorted(cats_all.items())),
                    "test_events": int(len(test)), "test_attack_events": int(A.label[test].sum()),
                    "test_unusual_events": int((A.unusual[test] & (A.label[test] == 0)).sum())},
        "as_shipped": shipped, "tuned": tuned,
        "sweep_validation": sweeps_val, "sweep_test": sweeps_test,
        "by_category": by_cat, "campaigns_by_type": by_type, "latency": latency,
        "recommended": {"detector": "hybrid_fp", "setting": "risk_medium_min", "threshold": int(rec_thr),
                        "selection_rule": f"highest F1 on the validation days with at most {int(max_unusual_fpr * 100)} % of "
                                          f"legitimate-but-unusual logins alerting; ties go to the higher threshold"},
        "notes": [
            "All data is synthetic and generated independently of the detectors; absolute numbers say nothing about real-world accuracy.",
            "Legitimate-but-unusual behaviour (new devices, travel, VPNs) is over-represented so its false-positive rate can be measured; real precision would be lower.",
            "Attack events are a large share of this data (see attack_share). With real traffic, where attacks are rare, precision falls even if recall and false-positive rate stay the same.",
            "Event-level metrics count every attack event; campaign-level recall counts a campaign as caught if any of its events alerts.",
            "Thresholds are chosen on validation days and reported on separate test days; the model is fitted only on the earlier train days.",
            "Decision latency excludes feature extraction, which is shared by all detectors and reported separately.",
        ],
    }
