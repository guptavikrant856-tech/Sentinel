"""Login event pipeline: features -> ML -> risk score -> stored event -> incidents.

Used by the real authentication flow and by the Detection Lab (is_demo=True). The two never mix:
every window query is scoped to the same is_demo value as the event being processed.
"""
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..ml import isolation
from ..models import Incident, LoginEvent, TrustedDevice, User
from ..security import hash_device_token, new_device_token
from ..util import haversine_km, ip_prefix, parse_user_agent, utcnow
from . import geo as geo_service
from .incidents import evaluate_incidents
from . import detectors
from .settings_service import DetectionSettings, get_settings


def _device_state(db: Session, user: Optional[User], token: Optional[str], cfg: DetectionSettings):
    """-> (matched device | None, new_device flag, strength, number of known devices)"""
    if user is None:
        return None, False, 0.0, 0
    devices = list(db.scalars(select(TrustedDevice).where(TrustedDevice.user_id == user.id)))
    active = [d for d in devices if not d.revoked]
    match = None
    if token:
        h = hash_device_token(token)
        match = next((d for d in active if d.token_hash == h), None)
    if match:
        return match, False, (0.0 if match.trusted else 0.4), len(active)
    if devices:  # the account has history, this device is not part of it (or was revoked)
        return None, True, 1.0, len(active)
    return None, False, 0.0, 0  # first ever device: nothing to compare against


def _register_device(db: Session, user: User, match: Optional[TrustedDevice], token: Optional[str], browser: str,
                     os_: str, now: datetime, is_demo: bool, cfg: DetectionSettings) -> tuple[TrustedDevice, Optional[str]]:
    if match:
        match.last_seen, match.login_count = now, match.login_count + 1
        match.browser, match.os = browser, os_
        if not match.trusted and match.login_count >= cfg.trust_after_logins:
            match.trusted = True
        return match, None
    had_any = db.scalar(select(func.count()).select_from(TrustedDevice).where(TrustedDevice.user_id == user.id)) or 0
    raw = token if (is_demo and token and not db.scalar(
        select(TrustedDevice.id).where(TrustedDevice.token_hash == hash_device_token(token)))) else new_device_token()
    dev = TrustedDevice(user_id=user.id, token_hash=hash_device_token(raw), browser=browser, os=os_, first_seen=now,
                        last_seen=now, login_count=1, trusted=bool(cfg.first_device_trusted and had_any == 0),
                        revoked=False, is_demo=is_demo)
    db.add(dev)
    db.flush()
    return dev, (None if is_demo else raw)


def process_login(db: Session, *, user: Optional[User], identifier: str, ip: str, user_agent: Optional[str],
                  success: bool, device_token: Optional[str] = None, now: Optional[datetime] = None,
                  is_demo: bool = False, geo: Optional[geo_service.Geo] = None, commit: bool = True, use_ml: bool = True) -> dict:
    cfg = get_settings(db)
    now = now or utcnow()
    browser, os_ = parse_user_agent(user_agent)
    geo = geo or geo_service.lookup(ip)

    scope = (LoginEvent.is_demo == is_demo, LoginEvent.created_at <= now)
    fwin = now - timedelta(minutes=cfg.failed_window_minutes)
    swin = now - timedelta(minutes=cfg.spray_window_minutes)

    prior_failed = db.scalar(select(func.count()).select_from(LoginEvent).where(
        *scope, LoginEvent.account_identifier == identifier, LoginEvent.success.is_(False), LoginEvent.created_at >= fwin)) or 0
    ip_prior = db.scalar(select(func.count()).select_from(LoginEvent).where(
        *scope, LoginEvent.ip == ip, LoginEvent.created_at >= fwin)) or 0
    ip_accounts = set(db.scalars(select(LoginEvent.account_identifier).where(
        *scope, LoginEvent.ip == ip, LoginEvent.success.is_(False), LoginEvent.created_at >= swin).distinct()))
    acct_ips = set(db.scalars(select(LoginEvent.ip).where(
        *scope, LoginEvent.account_identifier == identifier, LoginEvent.success.is_(False), LoginEvent.created_at >= fwin).distinct()))
    if not success:
        ip_accounts.add(identifier)
        acct_ips.add(ip)

    match, new_device, dev_strength, known_devices = _device_state(db, user, device_token, cfg)

    known_network = False
    if user is not None and new_device and success:
        # networks this account has used from a *trusted* device; an attacker's own network is not counted
        trusted_ips = db.scalars(select(LoginEvent.ip).join(TrustedDevice, LoginEvent.device_id == TrustedDevice.id).where(
            *scope, LoginEvent.user_id == user.id, LoginEvent.success.is_(True), TrustedDevice.trusted.is_(True),
            TrustedDevice.revoked.is_(False)).distinct().limit(500))
        known_network = ip_prefix(ip) in {ip_prefix(x) for x in trusted_ips}

    distance = hours_since_prev = speed = None
    new_country = impossible = False
    known_countries: set[str] = set()
    if user is not None:
        prev = db.scalars(select(LoginEvent).where(
            *scope, LoginEvent.user_id == user.id, LoginEvent.success.is_(True)).order_by(
            LoginEvent.created_at.desc())).first()
        if prev:
            hours_since_prev = max((now - prev.created_at).total_seconds() / 3600, 0.0)
        if success:
            known_countries = {c for c in db.scalars(select(LoginEvent.country).where(
                *scope, LoginEvent.user_id == user.id, LoginEvent.success.is_(True),
                LoginEvent.geo_available.is_(True)).distinct()) if c}
            if geo.available:
                new_country = bool(known_countries) and geo.country not in known_countries
                if prev and prev.geo_available and prev.lat is not None and geo.lat is not None:
                    distance = haversine_km(prev.lat, prev.lon, geo.lat, geo.lon)
                    speed = distance / max(hours_since_prev or 0.0, 0.01)
                    impossible = distance >= cfg.impossible_min_distance_km and speed > cfg.impossible_speed_kmh

    features = {
        "success": success,
        "failed_attempts": prior_failed + (0 if success else 1),
        "ip_attempts": ip_prior + 1,
        "ip_distinct_accounts": len(ip_accounts),
        "account_distinct_ips": len(acct_ips),
        "new_device": new_device, "device_strength": dev_strength, "known_devices": known_devices,
        "known_network": known_network,
        "new_country": new_country, "country": geo.country if geo.available else None,
        "known_countries": len(known_countries),
        "hour": now.hour + now.minute / 60,
        "hours_since_prev": hours_since_prev, "distance_km": distance, "speed_kmh": speed,
        "impossible_travel": impossible,
        "geo_available": geo.available,
    }

    det = detectors.detect(features, cfg, use_ml=use_ml)
    ml, risk = det["ml"], det["hybrid"]
    features["rule_only_score"] = det["rule"]["score"]  # lets the UI show what the rules alone would have said

    dev, issued_token = None, None
    if success and user is not None:
        dev, issued_token = _register_device(db, user, match, device_token, browser, os_, now, is_demo, cfg)
        user.last_login_at = now
    elif match:
        dev = match

    ev = LoginEvent(
        user_id=user.id if user else None, account_identifier=identifier, ip=ip,
        country=geo.country, city=geo.city, lat=geo.lat, lon=geo.lon, geo_available=geo.available,
        geo_source=geo.source if geo.available else None, browser=browser, os=os_,
        device_id=dev.id if dev else None, success=success, risk_score=risk["score"], risk_level=risk["level"],
        signals=risk["signals"], features={k: (round(v, 3) if isinstance(v, float) else v) for k, v in features.items()},
        ml_available=ml is not None, ml_raw_score=ml["raw"] if ml else None,
        ml_normalized=ml["normalized"] if ml else None, ml_flagged=ml["flagged"] if ml else None,
        is_new_device=new_device, is_new_country=new_country, is_demo=is_demo, created_at=now)
    db.add(ev)
    db.flush()
    incidents: list[Incident] = evaluate_incidents(db, ev, features, cfg)
    if commit:
        db.commit()
    return {"event": ev, "risk": risk, "features": features, "incidents": incidents,
            "device_token": issued_token, "ml_available": ml is not None}
