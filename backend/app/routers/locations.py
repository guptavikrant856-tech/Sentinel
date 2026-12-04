from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Incident, LoginEvent
from ..security import AuthContext, require_admin
from ..serializers import event_out, incident_out
from ..services import geo
from ..services.settings_service import get_settings
from ..util import haversine_km, iso
from .common import ModeQ, is_demo

router = APIRouter(prefix="/api/locations", tags=["locations"])


@router.get("")
def overview(mode: str = ModeQ, db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    demo, cfg = is_demo(mode), get_settings(db)
    base = (LoginEvent.is_demo == demo, LoginEvent.geo_available.is_(True))
    status = geo.provider_status()
    geo_events = db.scalars(select(LoginEvent).where(*base, LoginEvent.success.is_(True))
                            .order_by(LoginEvent.created_at.desc()).limit(400)).all()

    countries = db.execute(select(LoginEvent.country, func.count(), func.min(LoginEvent.created_at),
                                  func.max(LoginEvent.created_at), func.count(func.distinct(LoginEvent.account_identifier)))
                           .where(*base, LoginEvent.country.is_not(None)).group_by(LoginEvent.country)
                           .order_by(func.count().desc())).all()
    unfamiliar = db.scalars(select(LoginEvent).where(*base, LoginEvent.is_new_country.is_(True))
                            .order_by(LoginEvent.created_at.desc()).limit(25)).all()

    # time between consecutive successful logins per account (chronological)
    by_acct: dict[str, list[LoginEvent]] = {}
    for e in reversed(geo_events):
        by_acct.setdefault(e.account_identifier, []).append(e)
    hops = []
    for acct, evs in by_acct.items():
        for a, b in zip(evs, evs[1:]):
            if a.lat is None or b.lat is None or (a.city, a.country) == (b.city, b.country):
                continue
            hours = max((b.created_at - a.created_at).total_seconds() / 3600, 0.0)
            dist = haversine_km(a.lat, a.lon, b.lat, b.lon)
            speed = dist / max(hours, 0.01)
            hops.append({"account": acct, "from": f"{a.city or '?'}, {a.country}", "to": f"{b.city or '?'}, {b.country}",
                         "at": iso(b.created_at), "distance_km": round(dist), "hours": round(hours, 2),
                         "speed_kmh": round(speed), "flagged": dist >= cfg.impossible_min_distance_km and speed > cfg.impossible_speed_kmh})
    hops.sort(key=lambda h: h["at"], reverse=True)

    incidents = db.scalars(select(Incident).where(Incident.is_demo == demo, Incident.type == "impossible_travel")
                           .order_by(Incident.last_seen.desc()).limit(10)).all()
    points = [{"id": e.id, "lat": e.lat, "lon": e.lon, "city": e.city, "country": e.country, "account": e.account_identifier,
               "risk_level": e.risk_level, "at": iso(e.created_at)} for e in geo_events[:150]]
    return {"geo": status, "points": points,
            "countries": [{"country": c, "logins": n, "first_seen": iso(f), "last_seen": iso(l), "accounts": acc}
                          for c, n, f, l, acc in countries],
            "unfamiliar": [event_out(e) for e in unfamiliar], "hops": hops[:40],
            "impossible_incidents": [incident_out(i) for i in incidents],
            "limits": {"speed_kmh": cfg.impossible_speed_kmh, "min_distance_km": cfg.impossible_min_distance_km}}
