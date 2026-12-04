from .models import Incident, LoginEvent, Notification, TrustedDevice
from .util import iso


def event_out(e: LoginEvent, detail: bool = False) -> dict:
    d = {
        "id": e.id, "timestamp": iso(e.created_at), "account": e.account_identifier, "ip": e.ip,
        "country": e.country, "city": e.city, "geo_available": e.geo_available,
        "browser": e.browser, "os": e.os, "success": e.success, "risk_score": e.risk_score,
        "risk_level": e.risk_level, "reasons": [s["label"] for s in (e.signals or [])],
        "is_demo": e.is_demo, "is_new_device": e.is_new_device, "is_new_country": e.is_new_country,
    }
    if detail:
        d.update({
            "lat": e.lat, "lon": e.lon, "geo_source": e.geo_source, "signals": e.signals or [],
            "features": e.features or {}, "device_id": e.device_id,
            "model": {"available": e.ml_available, "raw_score": e.ml_raw_score, "normalized": e.ml_normalized,
                      "flagged": e.ml_flagged},
        })
    return d


def incident_out(i: Incident) -> dict:
    return {"id": i.id, "type": i.type, "severity": i.severity, "status": i.status, "risk_score": i.risk_score,
            "title": i.title, "accounts": i.accounts, "ips": i.ips, "evidence": i.evidence,
            "recommended_response": i.recommended_response, "event_count": i.event_count,
            "first_seen": iso(i.first_seen), "last_seen": iso(i.last_seen), "is_demo": i.is_demo}


def device_out(d: TrustedDevice) -> dict:
    return {"id": d.id, "account": d.user.email, "browser": d.browser, "os": d.os, "first_seen": iso(d.first_seen),
            "last_seen": iso(d.last_seen), "login_count": d.login_count, "trusted": d.trusted, "revoked": d.revoked,
            "is_demo": d.is_demo}


def notification_out(n: Notification) -> dict:
    inc = n.incident
    return {"id": n.id, "severity": n.severity, "title": n.title, "body": n.body, "read": n.read,
            "created_at": iso(n.created_at), "incident_id": n.incident_id,
            "incident_type": inc.type if inc else None, "incident_status": inc.status if inc else None,
            "email_status": n.email_status, "email_detail": n.email_detail, "is_demo": n.is_demo}
