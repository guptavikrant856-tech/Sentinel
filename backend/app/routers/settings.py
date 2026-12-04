from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..ml import isolation
from ..models import AuditEvent, LoginEvent
from ..security import AuthContext, require_admin, require_unrestricted_admin
from ..services import geo, notify
from ..services.audit import audit
from ..services.risk import SIGNALS
from ..services.settings_service import DetectionSettings, get_settings, update_settings
from ..serializers import event_out
from ..util import iso
from .common import ModeQ, is_demo

router = APIRouter(prefix="/api", tags=["settings"])


@router.get("/settings")
def read_settings(db: Session = Depends(get_db), ctx: AuthContext = Depends(require_admin)):
    return {"settings": get_settings(db).model_dump(),
            "integrations": {"smtp_configured": notify.smtp_configured(), "geo": geo.provider_status(),
                             "sklearn_available": isolation.SKLEARN_OK},
            "defaults": DetectionSettings().model_dump(), "restricted": ctx.restricted}


@router.put("/settings")
def write_settings(patch: dict = Body(...), db: Session = Depends(get_db),
                   ctx: AuthContext = Depends(require_unrestricted_admin)):
    unknown = set(patch) - set(DetectionSettings.model_fields)
    if unknown:
        raise HTTPException(422, {"message": "Unknown setting(s): " + ", ".join(sorted(unknown)), "fields": {}})
    before = get_settings(db).model_dump()
    try:
        new = update_settings(db, patch)
    except ValidationError as exc:
        fields = {".".join(str(p) for p in e["loc"]) or "_": e["msg"] for e in exc.errors()}
        raise HTTPException(422, {"message": "Some settings are out of range.", "fields": fields})
    changed = {k: {"from": before[k], "to": v} for k, v in new.model_dump().items() if before[k] != v}
    audit(db, ctx.user, "settings.update", "detection", changed)
    db.commit()
    return {"settings": new.model_dump(), "changed": list(changed)}


@router.get("/audit")
def audit_log(page: int = Query(1, ge=1), page_size: int = Query(15, ge=5, le=100), db: Session = Depends(get_db),
              _: AuthContext = Depends(require_admin)):
    total = db.scalar(select(func.count()).select_from(AuditEvent)) or 0
    rows = db.scalars(select(AuditEvent).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
                      .offset((page - 1) * page_size).limit(page_size)).all()
    return {"items": [{"id": a.id, "at": iso(a.created_at), "actor": a.actor_email, "action": a.action,
                       "target": a.target, "detail": a.detail} for a in rows], "total": total, "page": page,
            "page_size": page_size}


@router.get("/risk/config")
def risk_config(db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    cfg = get_settings(db)
    return {
        "thresholds": {"medium": cfg.risk_medium_min, "high": cfg.risk_high_min, "critical": cfg.risk_critical_min},
        "signals": [{"key": k, "label": v[0], "group": v[1], "weight": getattr(cfg, v[2])} for k, v in SIGNALS.items()],
        "caps": {"auth_failure": cfg.cap_auth_failure, "location": cfg.cap_location},
        "formula": "score = clamp(round(Σ group_totals), 0, 100). Inside a group the strongest signal counts in full and the "
                   "others at 50 %; the group total is limited by its cap. Each signal = strength (0–1) × weight.",
    }


@router.get("/risk/recent")
def risk_recent(mode: str = ModeQ, db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    rows = db.scalars(select(LoginEvent).where(LoginEvent.is_demo == is_demo(mode), LoginEvent.risk_score > 0)
                      .order_by(LoginEvent.created_at.desc()).limit(12)).all()
    return {"items": [event_out(e, detail=True) for e in rows]}
