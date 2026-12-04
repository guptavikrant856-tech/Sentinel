"""Isolation Forest anomaly detection: feature vectors, training, serialisation, inference, evaluation.

Preprocessing (median imputation of missing values) lives inside the serialised sklearn Pipeline, so
training and inference always share the same transformation.
"""
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import numpy as np

from ..config import config

try:  # keep the app (and rule-based detection) working when scikit-learn is absent
    import joblib
    from sklearn.ensemble import IsolationForest
    from sklearn.impute import SimpleImputer
    from sklearn.pipeline import Pipeline
    SKLEARN_OK = True
except Exception:  # pragma: no cover
    SKLEARN_OK = False

MODEL_NAME = "IsolationForest"
FEATURES = [
    ("failed_attempts_5m", "Failed attempts on the account in the detection window"),
    ("ip_attempts_5m", "Attempts from the source IP in the detection window"),
    ("is_new_device", "1 if the device was not recognised"),
    ("is_new_country", "1 if the country is new for the account"),
    ("hour_sin", "Hour of day (UTC), sine component"),
    ("hour_cos", "Hour of day (UTC), cosine component"),
    ("log_hours_since_prev", "log(1 + hours since the previous successful login)"),
    ("log_distance_km", "log(1 + km from the previous login location)"),
]
FEATURE_NAMES = [f[0] for f in FEATURES]
_cache: dict = {"bundle": None, "mtime": None, "mem": False}


def model_path() -> Path:
    return config.MODEL_DIR / "isolation_forest.joblib"


def vectorize(f: dict) -> list[float]:
    """Event features -> model vector. Missing/invalid values become NaN (imputed by the pipeline)."""
    def num(key, transform=lambda x: x):
        v = f.get(key)
        try:
            if v is None or (isinstance(v, float) and math.isnan(v)):
                return float("nan")
            return float(transform(float(v)))
        except (TypeError, ValueError):
            return float("nan")

    hour = f.get("hour")
    try:
        h = float(hour)
        hs, hc = math.sin(2 * math.pi * h / 24), math.cos(2 * math.pi * h / 24)
    except (TypeError, ValueError):
        hs = hc = float("nan")
    return [
        num("failed_attempts", lambda x: min(max(x, 0), 100)),
        num("ip_attempts", lambda x: min(max(x, 0), 200)),
        1.0 if f.get("new_device") else 0.0,
        1.0 if f.get("new_country") else 0.0,
        hs, hc,
        num("hours_since_prev", lambda x: math.log1p(min(max(x, 0), 24 * 365))),
        num("distance_km", lambda x: math.log1p(min(max(x, 0), 20100))),
    ]


# ---------- synthetic data (clearly labelled wherever it is used) ----------
def synthetic_normal(n: int, rng: np.random.Generator) -> np.ndarray:
    rows = []
    for _ in range(n):
        hour = float(np.clip(rng.normal(13, 3.5), 0, 23.99))
        gap = float(rng.exponential(18))
        far = rng.random() < 0.04
        rows.append(vectorize({
            "failed_attempts": int(rng.poisson(0.12)),
            "ip_attempts": 1 + int(rng.poisson(0.2)),
            "new_device": rng.random() < 0.03,
            "new_country": rng.random() < 0.005,
            "hour": hour,
            "hours_since_prev": None if rng.random() < 0.02 else gap,
            "distance_km": float(rng.exponential(2500)) if far else float(rng.exponential(8)),
        }))
    return np.array(rows, dtype=float)


def synthetic_anomalies(n: int, rng: np.random.Generator) -> np.ndarray:
    rows = []
    for _ in range(n):
        kind = rng.integers(0, 3)
        base = {"failed_attempts": 0, "ip_attempts": 1, "new_device": False, "new_country": False,
                "hour": float(rng.uniform(0, 24)), "hours_since_prev": float(rng.exponential(18)), "distance_km": 5.0}
        if kind == 0:     # burst of failures
            base.update(failed_attempts=int(rng.integers(8, 40)), ip_attempts=int(rng.integers(10, 80)))
        elif kind == 1:   # unfamiliar device + country + far, short gap, small hours
            base.update(new_device=True, new_country=True, hour=float(rng.uniform(1, 5)),
                        hours_since_prev=float(rng.uniform(0.2, 3)), distance_km=float(rng.uniform(4000, 14000)))
        else:             # dormant account, odd hour, new device
            base.update(new_device=True, hour=float(rng.uniform(1, 5)), hours_since_prev=float(rng.uniform(500, 3000)),
                        failed_attempts=int(rng.integers(2, 6)))
        rows.append(vectorize(base))
    return np.array(rows, dtype=float)


def _pipeline(n_estimators: int, contamination: float, seed: int = 7):
    return Pipeline([
        ("impute", SimpleImputer(strategy="median", keep_empty_features=True)),
        ("forest", IsolationForest(n_estimators=n_estimators, contamination=contamination, random_state=seed)),
    ])


def evaluate(pipe, X: np.ndarray, y: Optional[np.ndarray] = None) -> dict:
    """y: 1 = anomaly, 0 = normal (only available for synthetic data)."""
    pred = (pipe.predict(X) == -1).astype(int)
    out = {"n_eval": int(len(X)), "flagged_rate": round(float(pred.mean()), 4)}
    if y is not None:
        tp = int(((pred == 1) & (y == 1)).sum())
        fp = int(((pred == 1) & (y == 0)).sum())
        fn = int(((pred == 0) & (y == 1)).sum())
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        out.update(precision=round(precision, 4), recall=round(recall, 4), f1=round(f1, 4),
                   labelled=True, note="Computed on a separate, synthetic labelled test set. "
                                       "It says nothing about accuracy on real logins.")
    else:
        out.update(labelled=False, note="No labels exist for real events, so precision/recall are not computed. "
                                        "flagged_rate is the share of held-out events the model flags.")
    return out


def train(real_X: Optional[np.ndarray], params: dict) -> dict:
    """Train and persist the model. Uses real_X when provided, otherwise labelled-synthetic data.
    Returns metadata for the ModelMeta table."""
    if not SKLEARN_OK:
        raise RuntimeError("scikit-learn is not installed")
    n_est, contamination = params["n_estimators"], params["contamination"]
    if real_X is not None:
        split = int(len(real_X) * 0.8)  # chronological split: never evaluate on training events
        X_train, X_test, y_test, source = real_X[:split], real_X[split:], None, "real"
    else:
        rng = np.random.default_rng(1234)
        n = params["synthetic_samples"]
        X_train = np.vstack([synthetic_normal(int(n * 0.98), rng), synthetic_anomalies(n - int(n * 0.98), rng)])
        rng.shuffle(X_train)
        test_rng = np.random.default_rng(98765)  # different seed => disjoint test set
        Xn, Xa = synthetic_normal(1500, test_rng), synthetic_anomalies(300, test_rng)
        X_test, y_test = np.vstack([Xn, Xa]), np.array([0] * len(Xn) + [1] * len(Xa))
        source = "synthetic"
    bundle = fit_bundle(X_train, n_est, contamination, source)
    metrics = evaluate(bundle["pipeline"], X_test, y_test)
    persisted = True
    try:
        config.MODEL_DIR.mkdir(parents=True, exist_ok=True)
        joblib.dump(bundle, model_path())
        _cache.update(bundle=bundle, mtime=model_path().stat().st_mtime, mem=False)
    except OSError:  # read-only filesystem (serverless): keep the model in memory for this process
        persisted = False
        _cache.update(bundle=bundle, mtime=None, mem=True)
    return {"name": MODEL_NAME, "n_samples": int(len(X_train)), "data_source": source, "features": FEATURE_NAMES,
            "params": params, "metrics": metrics, "path": str(model_path()) if persisted else "(memory)"}


def fit_bundle(X_train: np.ndarray, n_estimators: int, contamination: float, source: str, seed: int = 7) -> dict:
    """Fit the imputer + Isolation Forest pipeline and the score-normalisation anchors. No disk access."""
    if not SKLEARN_OK:
        raise RuntimeError("scikit-learn is not installed")
    pipe = _pipeline(n_estimators, contamination, seed).fit(X_train)
    scores = pipe[-1].score_samples(pipe[:-1].transform(X_train))
    lo, hi = float(np.percentile(scores, 1)), float(np.median(scores))
    return {"pipeline": pipe, "lo": lo, "hi": hi, "features": FEATURE_NAMES,
            "trained_at": datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
            "source": source, "n_train": int(len(X_train))}


def _auto_train() -> Optional[dict]:
    """In-memory, clearly-labelled synthetic model for hosts with no persistent disk."""
    from ..services.settings_service import DetectionSettings
    cfg = DetectionSettings()
    rng = np.random.default_rng(1234)
    n = cfg.ml_synthetic_samples
    X = np.vstack([synthetic_normal(int(n * 0.98), rng), synthetic_anomalies(n - int(n * 0.98), rng)])
    rng.shuffle(X)
    bundle = fit_bundle(X, cfg.ml_n_estimators, cfg.ml_contamination, "synthetic")
    _cache.update(bundle=bundle, mtime=None, mem=True)
    return bundle


def load() -> Optional[dict]:
    if not SKLEARN_OK:
        return None
    p = model_path()
    if not p.exists():
        if _cache["mem"] and _cache["bundle"] is not None:
            return _cache["bundle"]
        _cache.update(bundle=None, mtime=None)
        if config.AUTO_TRAIN:
            return _auto_train()
        return None
    m = p.stat().st_mtime
    if _cache["bundle"] is None or _cache["mtime"] != m:
        try:
            _cache.update(bundle=joblib.load(p), mtime=m)
        except Exception:
            _cache.update(bundle=None, mtime=None)
    return _cache["bundle"]


def reset_cache() -> None:
    _cache.update(bundle=None, mtime=None, mem=False)


def predict(features: dict, bundle: Optional[dict] = None) -> Optional[dict]:
    """None when the model is unavailable. 'normalized' is 0 (typical) .. 1 (as rare as the rarest 1 % of
    training events); it is a rarity score, not a probability. Pass `bundle` to score with a specific model."""
    bundle = bundle or load()
    if bundle is None:
        return None
    pipe = bundle["pipeline"]
    X = np.array([vectorize(features)], dtype=float)
    raw = float(pipe[-1].score_samples(pipe[:-1].transform(X))[0])
    span = max(bundle["hi"] - bundle["lo"], 1e-9)
    norm = float(min(1.0, max(0.0, (bundle["hi"] - raw) / span)))
    flagged = bool(pipe.predict(X)[0] == -1)
    return {"raw": raw, "normalized": norm, "flagged": flagged}


def predict_batch(feature_dicts: list[dict], bundle: dict) -> tuple[np.ndarray, np.ndarray]:
    """Vectorised scoring for evaluation: returns (normalised scores, flagged booleans)."""
    pipe = bundle["pipeline"]
    X = np.array([vectorize(f) for f in feature_dicts], dtype=float)
    raw = pipe[-1].score_samples(pipe[:-1].transform(X))
    span = max(bundle["hi"] - bundle["lo"], 1e-9)
    return np.clip((bundle["hi"] - raw) / span, 0.0, 1.0), pipe.predict(X) == -1
