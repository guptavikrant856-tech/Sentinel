from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Incident, LoginEvent
from ..security import AuthContext, require_admin
from ..serializers import event_out, incident_out
from ..services.audit import audit
from .common import ModeQ, is_demo

router = APIRouter(prefix="/api/incidents", tags=["incidents"])
STATUSES = ("new", "investigating", "resolved", "false_positive")


@router.get("")
def list_incidents(mode: str = ModeQ, status: Optional[str] = Query(None, pattern="^(new|investigating|resolved|false_positive)$"),
                   severity: Optional[str] = Query(None, pattern="^(low|medium|high|critical)$"),
                   type: Optional[str] = Query(None, max_length=40), page: int = Query(1, ge=1),
                   page_size: int = Query(20, ge=5, le=100), db: Session = Depends(get_db),
                   _: AuthContext = Depends(require_admin)):
    conds = [Incident.is_demo == is_demo(mode)]
    if status:
        conds.append(Incident.status == status)
    if severity:
        conds.append(Incident.severity == severity)
    if type:
        conds.append(Incident.type == type)
    total = db.scalar(select(func.count()).select_from(Incident).where(*conds)) or 0
    rows = db.scalars(select(Incident).where(*conds).order_by(Incident.last_seen.desc())
                      .offset((page - 1) * page_size).limit(page_size)).all()
    counts = dict(db.execute(select(Incident.status, func.count()).where(Incident.is_demo == is_demo(mode))
                             .group_by(Incident.status)).all())
    return {"items": [incident_out(i) for i in rows], "total": total, "page": page, "page_size": page_size,
            "status_counts": {s: counts.get(s, 0) for s in STATUSES}}


@router.get("/{incident_id}")
def get_incident(incident_id: int, db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found.")
    events = db.scalars(select(LoginEvent).where(
        LoginEvent.is_demo == inc.is_demo, LoginEvent.account_identifier.in_(inc.accounts or ["_"]),
        LoginEvent.created_at >= inc.first_seen, LoginEvent.created_at <= inc.last_seen)
        .order_by(LoginEvent.created_at.desc()).limit(25)).all()
    return {**incident_out(inc), "events": [event_out(e) for e in events]}


class StatusIn(BaseModel):
    status: str


@router.patch("/{incident_id}/status")
def set_status(incident_id: int, body: StatusIn, db: Session = Depends(get_db), ctx: AuthContext = Depends(require_admin)):
    if body.status not in STATUSES:
        raise HTTPException(422, f"Status must be one of: {', '.join(STATUSES)}.")
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found.")
    old = inc.status
    inc.status = body.status
    audit(db, ctx.user, "incident.status", f"incident:{inc.id}", {"from": old, "to": body.status, "demo": inc.is_demo})
    db.commit()
    return incident_out(inc)
