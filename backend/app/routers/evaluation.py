"""Evaluation results: precomputed rule vs ML vs hybrid comparison, optional re-run, and threshold apply."""
import json
import os
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..db import get_db
from ..security import AuthContext, require_admin, require_unrestricted_admin
from ..services.audit import audit
from ..services.settings_service import get_settings, update_settings

router = APIRouter(prefix="/api/evaluation", tags=["evaluation"])
RESULTS = Path(__file__).resolve().parent.parent / "evaluation" / "results.json"
SERVERLESS = bool(os.getenv("VERCEL"))


def _load() -> dict | None:
    try:
        return json.loads(RESULTS.read_text())
    except (OSError, ValueError):
        return None


@router.get("")
def get_results(db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    cfg = get_settings(db)
    return {"results": _load(), "current_threshold": cfg.risk_medium_min, "can_run": not SERVERLESS}


class RunIn(BaseModel):
    seeds: int = Field(1, ge=1, le=2)
    users: int = Field(25, ge=15, le=40)


@router.post("/run")
def run_eval(body: RunIn, db: Session = Depends(get_db), ctx: AuthContext = Depends(require_unrestricted_admin)):
    if SERVERLESS:
        raise HTTPException(409, "Re-running is disabled on serverless hosting. Run `python evaluate.py` locally and redeploy.")
    from ..evaluation import runner
    res = runner.run(body.seeds, body.users, 28)
    try:
        RESULTS.write_text(json.dumps(res, indent=1))
    except OSError:
        pass
    audit(db, ctx.user, "evaluation.run", "evaluation", {"seeds": body.seeds, "users": body.users})
    db.commit()
    return {"results": res, "current_threshold": get_settings(db).risk_medium_min, "can_run": True}


class ApplyIn(BaseModel):
    threshold: int = Field(ge=1, le=98)


@router.post("/apply-threshold")
def apply(body: ApplyIn, db: Session = Depends(get_db), ctx: AuthContext = Depends(require_unrestricted_admin)):
    cfg = get_settings(db)
    patch = {"risk_medium_min": body.threshold}
    if cfg.risk_high_min <= body.threshold:
        patch["risk_high_min"] = min(body.threshold + 25, 98)
    if cfg.risk_critical_min <= patch.get("risk_high_min", cfg.risk_high_min):
        patch["risk_critical_min"] = min(patch.get("risk_high_min", cfg.risk_high_min) + 20, 100)
    before = cfg.model_dump()
    try:
        new = update_settings(db, patch)
    except Exception as exc:
        raise HTTPException(422, f"That threshold is not valid with the current high/critical settings: {exc}")
    audit(db, ctx.user, "settings.update", "detection", {k: {"from": before[k], "to": v} for k, v in patch.items()})
    db.commit()
    return {"settings": new.model_dump()}
