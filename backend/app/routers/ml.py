import numpy as np
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..ml import isolation
from ..models import LoginEvent, ModelMeta
from ..security import AuthContext, require_admin, require_unrestricted_admin
from ..serializers import event_out
from ..services.audit import audit
from ..services.settings_service import get_settings
from ..util import iso
from .common import ModeQ, is_demo

router = APIRouter(prefix="/api/ml", tags=["ml"])


@router.get("/status")
def status(mode: str = ModeQ, db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    cfg = get_settings(db)
    bundle = isolation.load()
    meta = db.scalars(select(ModelMeta).order_by(ModelMeta.trained_at.desc())).first()
    real_events = db.scalar(select(func.count()).select_from(LoginEvent).where(LoginEvent.is_demo.is_(False))) or 0
    flagged = db.scalars(select(LoginEvent).where(LoginEvent.is_demo == is_demo(mode), LoginEvent.ml_flagged.is_(True))
                         .order_by(LoginEvent.created_at.desc()).limit(12)).all()
    scored = db.scalar(select(func.count()).select_from(LoginEvent).where(
        LoginEvent.is_demo == is_demo(mode), LoginEvent.ml_available.is_(True))) or 0
    return {
        "sklearn_available": isolation.SKLEARN_OK, "enabled": cfg.ml_enabled,
        "trained": bundle is not None,
        "model_name": isolation.MODEL_NAME,
        "status_text": "Trained" if bundle is not None else "Model not trained",
        "trained_at": iso(meta.trained_at) if meta else None,
        "n_samples": meta.n_samples if meta else (bundle["n_train"] if bundle else None),
        "data_source": meta.data_source if meta else (bundle["source"] if bundle else None),
        "params": meta.params if meta else None,
        "metrics": meta.metrics if meta else None,
        "features": [{"name": n, "description": d} for n, d in isolation.FEATURES],
        "real_events_available": real_events, "min_real_events": cfg.ml_min_real_events,
        "scored_events": scored,
        "flagged_events": [event_out(e) for e in flagged],
    }


class TrainIn(BaseModel):
    source: str = "auto"  # auto | synthetic


@router.post("/train")
def train(body: TrainIn, db: Session = Depends(get_db), ctx: AuthContext = Depends(require_unrestricted_admin)):
    if not isolation.SKLEARN_OK:
        raise HTTPException(503, "scikit-learn is not installed on the server.")
    if body.source not in ("auto", "synthetic"):
        raise HTTPException(422, "source must be 'auto' or 'synthetic'.")
    cfg = get_settings(db)
    real_X = None
    if body.source == "auto":
        rows = db.scalars(select(LoginEvent).where(LoginEvent.is_demo.is_(False)).order_by(LoginEvent.created_at)).all()
        if len(rows) >= cfg.ml_min_real_events:
            real_X = np.array([isolation.vectorize(r.features or {}) for r in rows], dtype=float)
    params = {"n_estimators": cfg.ml_n_estimators, "contamination": cfg.ml_contamination,
              "synthetic_samples": cfg.ml_synthetic_samples}
    try:
        result = isolation.train(real_X, params)
    except RuntimeError as exc:
        raise HTTPException(503, str(exc))
    db.add(ModelMeta(**result))
    audit(db, ctx.user, "model.train", isolation.MODEL_NAME, {"source": result["data_source"], "n": result["n_samples"]})
    db.commit()
    return {"ok": True, "data_source": result["data_source"], "n_samples": result["n_samples"], "metrics": result["metrics"],
            "message": ("Trained on synthetic data. Treat scores as a demonstration, not a baseline of your users."
                        if result["data_source"] == "synthetic" else "Trained on stored real login events.")}
