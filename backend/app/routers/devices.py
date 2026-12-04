from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import TrustedDevice
from ..security import AuthContext, require_user
from ..serializers import device_out
from ..services.audit import audit
from ..services.settings_service import get_settings
from .common import ModeQ, is_demo

router = APIRouter(prefix="/api/devices", tags=["devices"])


def _own(db, ctx, device_id):
    d = db.get(TrustedDevice, device_id)
    if not d or (ctx.user.role != "admin" and d.user_id != ctx.user.id):
        raise HTTPException(404, "Device not found.")
    return d


@router.get("")
def list_devices(mode: str = ModeQ, db: Session = Depends(get_db), ctx: AuthContext = Depends(require_user)):
    q = select(TrustedDevice).where(TrustedDevice.is_demo == is_demo(mode))
    if ctx.user.role != "admin":
        q = q.where(TrustedDevice.user_id == ctx.user.id)
    rows = db.scalars(q.order_by(TrustedDevice.last_seen.desc()).limit(300)).all()
    cfg = get_settings(db)
    return {"items": [device_out(d) for d in rows],
            "policy": {"trust_after_logins": cfg.trust_after_logins, "first_device_trusted": cfg.first_device_trusted}}


@router.post("/{device_id}/revoke")
def revoke(device_id: int, db: Session = Depends(get_db), ctx: AuthContext = Depends(require_user)):
    d = _own(db, ctx, device_id)
    d.revoked, d.trusted = True, False
    audit(db, ctx.user, "device.revoke", f"device:{d.id}", {"account": d.user.email})
    db.commit()
    return device_out(d)


@router.post("/{device_id}/trust")
def trust(device_id: int, db: Session = Depends(get_db), ctx: AuthContext = Depends(require_user)):
    d = _own(db, ctx, device_id)
    if d.revoked:
        raise HTTPException(409, "A revoked device cannot be trusted again. It must sign in again to be re-registered.")
    d.trusted = True
    audit(db, ctx.user, "device.trust", f"device:{d.id}", {"account": d.user.email})
    db.commit()
    return device_out(d)
