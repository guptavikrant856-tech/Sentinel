"""The three detectors and how they are fused.

SentinelAI is a hybrid detector. The same behavioural features feed:

  rule      explainable checks (failure windows, spraying, device, location, travel). They define WHAT is suspicious
            and are the only thing that can open pattern incidents on their own.
  ml        an Isolation Forest rarity score, normalised to 0..1. It knows nothing about passwords or thresholds.
  hybrid    one 0..100 score. Rule points are added first; the model then (a) adds a bounded term (at most
            w_ml_anomaly points, 20 by default, so by default it cannot reach the medium threshold on its own) and
            (b) discounts context-only evidence (new device / new country) when it rates the rest of the login as typical.
            Failure patterns and impossible travel are never discounted.

`detect()` returns all three views of one login so the interface and the evaluation can compare them.
"""
from typing import Optional

from ..ml import isolation
from .risk import score_login
from .settings_service import DetectionSettings


def rule_based(features: dict, cfg: DetectionSettings) -> dict:
    return score_login(features, None, cfg)


def ml_based(features: dict, cfg: DetectionSettings, bundle: Optional[dict] = None) -> Optional[dict]:
    return isolation.predict(features, bundle) if cfg.ml_enabled else None


def hybrid(features: dict, cfg: DetectionSettings, ml: Optional[dict]) -> dict:
    return score_login(features, ml["normalized"] if ml else None, cfg)


def detect(features: dict, cfg: DetectionSettings, use_ml: bool = True) -> dict:
    ml = ml_based(features, cfg) if use_ml else None
    rule = rule_based(features, cfg)
    fused = hybrid(features, cfg, ml)
    return {"rule": rule, "ml": ml, "hybrid": fused, "ml_contribution": fused["score"] - rule["score"]}
