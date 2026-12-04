from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import LoginEvent
from ..security import AuthContext, require_user
from ..serializers import event_out
from .common import ModeQ, is_demo

router = APIRouter(prefix="/api/events", tags=["events"])

SORTS = {"timestamp": LoginEvent.created_at, "account": LoginEvent.account_identifier, "ip": LoginEvent.ip,
         "risk": LoginEvent.risk_score, "result": LoginEvent.success, "country": LoginEvent.country}


def _scope(ctx: AuthContext, mode: str):
    conds = [LoginEvent.is_demo == is_demo(mode)]
    if ctx.user.role != "admin":  # users only ever see their own sign-ins
        conds.append(LoginEvent.user_id == ctx.user.id)
    return conds


@router.get("")
def list_events(mode: str = ModeQ, q: Optional[str] = Query(None, max_length=100), start: Optional[datetime] = None,
                end: Optional[datetime] = None, risk_level: Optional[str] = Query(None, pattern="^(low|medium|high)$"),
                result: Optional[str] = Query(None, pattern="^(success|failed)$"),
                sort: str = Query("timestamp"), direction: str = Query("desc", pattern="^(asc|desc)$"),
                page: int = Query(1, ge=1), page_size: int = Query(25, ge=5, le=100),
                db: Session = Depends(get_db), ctx: AuthContext = Depends(require_user)):
    conds = _scope(ctx, mode)
    if q:
        like = f"%{q.strip().lower()}%"
        conds.append(or_(func.lower(LoginEvent.account_identifier).like(like), LoginEvent.ip.like(like),
                         func.lower(func.coalesce(LoginEvent.country, "")).like(like),
                         func.lower(func.coalesce(LoginEvent.city, "")).like(like)))
    if start:
        conds.append(LoginEvent.created_at >= start.replace(tzinfo=None))
    if end:
        conds.append(LoginEvent.created_at <= end.replace(tzinfo=None))
    if risk_level:
        conds.append(LoginEvent.risk_level == risk_level)
    if result:
        conds.append(LoginEvent.success.is_(result == "success"))
    col = SORTS.get(sort, LoginEvent.created_at)
    order = col.asc() if direction == "asc" else col.desc()
    total = db.scalar(select(func.count()).select_from(LoginEvent).where(*conds)) or 0
    rows = db.scalars(select(LoginEvent).where(*conds).order_by(order, LoginEvent.id.desc())
                      .offset((page - 1) * page_size).limit(page_size)).all()
    return {"items": [event_out(e) for e in rows], "total": total, "page": page, "page_size": page_size}


@router.get("/{event_id}")
def get_event(event_id: int, mode: str = ModeQ, db: Session = Depends(get_db), ctx: AuthContext = Depends(require_user)):
    e = db.scalar(select(LoginEvent).where(LoginEvent.id == event_id, *_scope(ctx, mode)))
    if not e:
        raise HTTPException(404, "Event not found.")
    return event_out(e, detail=True)
