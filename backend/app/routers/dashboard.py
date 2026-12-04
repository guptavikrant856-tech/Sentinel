from datetime import datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Incident, LoginEvent
from ..security import AuthContext, require_admin
from ..services.settings_service import get_settings
from ..util import iso, utcnow
from .common import ModeQ, RangeQ, RANGES, is_demo
from ..serializers import event_out

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


def _bucket(db: Session, col, hourly: bool):
    if db.bind.dialect.name == "sqlite":
        return func.strftime("%Y-%m-%d %H:00:00" if hourly else "%Y-%m-%d 00:00:00", col)
    return func.date_trunc("hour" if hourly else "day", col)


def _as_dt(v) -> datetime:
    return v if isinstance(v, datetime) else datetime.strptime(str(v)[:19], "%Y-%m-%d %H:%M:%S")


def _totals(db, demo, start, end, medium_min):
    base = (LoginEvent.is_demo == demo, LoginEvent.created_at >= start, LoginEvent.created_at < end)
    total = db.scalar(select(func.count()).select_from(LoginEvent).where(*base)) or 0
    failed = db.scalar(select(func.count()).select_from(LoginEvent).where(*base, LoginEvent.success.is_(False))) or 0
    susp = db.scalar(select(func.count()).select_from(LoginEvent).where(*base, LoginEvent.risk_score >= medium_min)) or 0
    high = db.scalar(select(func.count()).select_from(Incident).where(
        Incident.is_demo == demo, Incident.first_seen >= start, Incident.first_seen < end,
        Incident.severity.in_(("high", "critical")))) or 0
    return {"total": total, "failed": failed, "suspicious": susp, "high_risk_incidents": high}


@router.get("/summary")
def summary(range_: str = RangeQ, mode: str = ModeQ, db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    demo, cfg = is_demo(mode), get_settings(db)
    now = utcnow()
    hourly = range_ == "24h"
    step = timedelta(hours=1) if hourly else timedelta(days=1)
    n_buckets = 24 if hourly else (7 if range_ == "7d" else 30)
    # windows are aligned to whole hours/days so KPIs and the chart always add up
    first = now.replace(minute=0, second=0, microsecond=0) if hourly else now.replace(hour=0, minute=0, second=0, microsecond=0)
    start = first - step * (n_buckets - 1)
    span = step * n_buckets

    kpis = _totals(db, demo, start, now + timedelta(seconds=1), cfg.risk_medium_min)
    previous = _totals(db, demo, start - span, start, cfg.risk_medium_min)

    # time series (grouped in SQL, gaps filled with zeros)
    b = _bucket(db, LoginEvent.created_at, hourly)
    rows = db.execute(select(b, LoginEvent.success, func.count()).where(
        LoginEvent.is_demo == demo, LoginEvent.created_at >= start).group_by(b, LoginEvent.success)).all()
    counts: dict[datetime, dict] = {}
    for bucket, success, n in rows:
        counts.setdefault(_as_dt(bucket), {"success": 0, "failed": 0})["success" if success else "failed"] += n
    series = []
    for i in range(n_buckets - 1, -1, -1):
        t = first - step * i
        c = counts.get(t, {"success": 0, "failed": 0})
        series.append({"t": iso(t), "success": c["success"], "failed": c["failed"]})

    risk_rows = dict(db.execute(select(LoginEvent.risk_level, func.count()).where(
        LoginEvent.is_demo == demo, LoginEvent.created_at >= start).group_by(LoginEvent.risk_level)).all())
    risk_dist = [{"level": lv, "count": risk_rows.get(lv, 0)} for lv in ("low", "medium", "high")]

    incs = db.scalars(select(Incident).where(Incident.is_demo == demo, Incident.first_seen >= start)).all()
    trend: dict[str, dict] = {}
    for i in incs:
        day = i.first_seen.strftime("%Y-%m-%d")
        d = trend.setdefault(day, {"day": day, "low": 0, "medium": 0, "high": 0, "critical": 0})
        d[i.severity] += 1
    days = (now.date() - start.date()).days + 1
    incident_trend = []
    for k in range(days - 1, -1, -1):
        day = (now - timedelta(days=k)).strftime("%Y-%m-%d")
        incident_trend.append(trend.get(day, {"day": day, "low": 0, "medium": 0, "high": 0, "critical": 0}))

    recent = db.scalars(select(LoginEvent).where(
        LoginEvent.is_demo == demo, LoginEvent.created_at >= start, LoginEvent.risk_score >= cfg.risk_medium_min
    ).order_by(LoginEvent.created_at.desc()).limit(8)).all()

    targeted = db.execute(select(LoginEvent.account_identifier, func.count().label("n")).where(
        LoginEvent.is_demo == demo, LoginEvent.created_at >= start, LoginEvent.success.is_(False)
    ).group_by(LoginEvent.account_identifier).order_by(func.count().desc()).limit(6)).all()

    ips = db.execute(select(
        LoginEvent.ip, func.count(), func.sum(case((LoginEvent.success.is_(False), 1), else_=0)),
        func.max(LoginEvent.risk_score)
    ).where(LoginEvent.is_demo == demo, LoginEvent.created_at >= start).group_by(LoginEvent.ip)
        .order_by(func.count().desc()).limit(6)).all()

    return {
        "mode": mode, "range": range_, "generated_at": iso(now), "kpis": kpis, "previous": previous,
        "series": series, "bucket": "hour" if hourly else "day", "risk_distribution": risk_dist,
        "incident_trend": incident_trend, "recent_suspicious": [event_out(e) for e in recent],
        "targeted_accounts": [{"account": a, "failed": n} for a, n in targeted],
        "source_ips": [{"ip": ip, "attempts": n, "failed": int(f or 0), "max_risk": r} for ip, n, f, r in ips],
        "thresholds": {"medium": cfg.risk_medium_min, "high": cfg.risk_high_min},
    }

