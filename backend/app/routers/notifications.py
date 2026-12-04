from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Incident, Notification
from ..security import AuthContext, require_admin
from ..serializers import notification_out
from .common import ModeQ, is_demo

router = APIRouter(prefix="/api/notifications", tags=["notifications"])

CATEGORIES = {
    "failures": ("repeated_failures", "brute_force", "password_spraying", "multi_source", "suspicious_success"),
    "device": ("unfamiliar_device",),
    "location": ("unusual_location", "impossible_travel"),
}


@router.get("")
def list_notifications(mode: str = ModeQ, severity: Optional[str] = Query(None, pattern="^(low|medium|high|critical)$"),
                       category: str = Query("all", pattern="^(all|critical|failures|device|location|unresolved)$"),
                       unread: bool = False, page: int = Query(1, ge=1), page_size: int = Query(20, ge=5, le=100),
                       db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    q = select(Notification).join(Incident, Notification.incident_id == Incident.id, isouter=True).where(
        Notification.is_demo == is_demo(mode))
    if severity:
        q = q.where(Notification.severity == severity)
    if unread:
        q = q.where(Notification.read.is_(False))
    if category == "critical":
        q = q.where(Notification.severity == "critical")
    elif category == "unresolved":
        q = q.where(Incident.status.in_(("new", "investigating")))
    elif category in CATEGORIES:
        q = q.where(Incident.type.in_(CATEGORIES[category]))
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = db.scalars(q.order_by(Notification.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    unread_count = db.scalar(select(func.count()).select_from(Notification).where(
        Notification.is_demo == is_demo(mode), Notification.read.is_(False))) or 0
    return {"items": [notification_out(n) for n in rows], "total": total, "page": page, "page_size": page_size,
            "unread": unread_count}


@router.get("/unread-count")
def unread_count(mode: str = ModeQ, db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    n = db.scalar(select(func.count()).select_from(Notification).where(
        Notification.is_demo == is_demo(mode), Notification.read.is_(False))) or 0
    return {"unread": n}


@router.post("/read-all")
def read_all(mode: str = ModeQ, db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    db.execute(update(Notification).where(Notification.is_demo == is_demo(mode)).values(read=True))
    db.commit()
    return {"ok": True}


@router.post("/{notification_id}/read")
def mark_read(notification_id: int, db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    n = db.get(Notification, notification_id)
    if not n:
        raise HTTPException(404, "Notification not found.")
    n.read = True
    db.commit()
    return notification_out(n)
