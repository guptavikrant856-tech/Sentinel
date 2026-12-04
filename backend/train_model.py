"""Train the Isolation Forest from the command line.

    python train_model.py              use stored real events if there are enough, else synthetic data
    python train_model.py --synthetic  force clearly-labelled synthetic data
"""
import argparse

import numpy as np
from sqlalchemy import select

from app.db import SessionLocal, init_db
from app.ml import isolation
from app.models import LoginEvent, ModelMeta
from app.services.settings_service import get_settings

ap = argparse.ArgumentParser()
ap.add_argument("--synthetic", action="store_true")
args = ap.parse_args()

init_db()
with SessionLocal() as db:
    cfg = get_settings(db)
    real_X = None
    if not args.synthetic:
        rows = db.scalars(select(LoginEvent).where(LoginEvent.is_demo.is_(False)).order_by(LoginEvent.created_at)).all()
        if len(rows) >= cfg.ml_min_real_events:
            real_X = np.array([isolation.vectorize(r.features or {}) for r in rows], dtype=float)
        else:
            print(f"Only {len(rows)} real events (need {cfg.ml_min_real_events}); using SYNTHETIC data.")
    params = {"n_estimators": cfg.ml_n_estimators, "contamination": cfg.ml_contamination,
              "synthetic_samples": cfg.ml_synthetic_samples}
    result = isolation.train(real_X, params)
    db.add(ModelMeta(**result))
    db.commit()
    print(f"Trained on {result['data_source']} data ({result['n_samples']} samples).")
    print("Metrics:", result["metrics"])
