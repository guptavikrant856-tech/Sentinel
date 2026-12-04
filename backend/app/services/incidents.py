"""Pattern-level detection: turns scored events into deduplicated incidents."""
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Incident, LoginEvent
from .notify import notify_incident
from .settings_service import DetectionSettings, severity_for

_SEV = {"low": 0, "medium": 1, "high": 2, "critical": 3}

RESPONSES = {
    "repeated_failures": "Check whether the account owner recognises the attempts. Rate limiting is already slowing the source; "
                         "the account is not locked, so the real user can still sign in. Ask for a password reset if the attempts are unexplained.",
    "brute_force": "Treat as a possible brute-force attempt. Block or throttle the source IPs at the edge, confirm the account has a strong unique "
                   "password, and require step-up verification or MFA for the next sign-in.",
    "password_spraying": "One source is trying a few passwords across many accounts. Block the source IP, review every targeted account for a "
                         "later successful login, and check for reused or weak passwords.",
    "multi_source": "Several IPs are targeting one account, which can indicate a distributed attack or a credential-stuffing run. "
                    "Review the IP list and require step-up verification for this account.",
    "suspicious_success": "A login succeeded right after repeated failures. Contact the account owner to confirm, review activity from this session, "
                          "and force a password reset if it was not them.",
    "unfamiliar_device": "Confirm the sign-in with the account owner. If it was not them, revoke the device on the Devices page and reset the password. "
                         "A new device alone is common and is not proof of compromise.",
    "unusual_location": "Confirm the location with the account owner. VPNs, mobile carriers and travel are common benign causes.",
    "impossible_travel": "Check whether a VPN or proxy explains the jump. If not, treat the later sign-in as suspicious: revoke its device and "
                         "require a password reset.",
    "ml_anomaly": "The anomaly detector rated this login as unusual. Review the event details and signals before acting; this is a lead, not a verdict.",
}
TITLES = {
    "repeated_failures": "Repeated failed logins on {a}",
    "brute_force": "Possible brute-force attempt on {a}",
    "password_spraying": "Possible password spraying from {i}",
    "multi_source": "Multiple sources failing against {a}",
    "suspicious_success": "Login succeeded after repeated failures on {a}",
    "unfamiliar_device": "Unfamiliar device signed in to {a}",
    "unusual_location": "Sign-in from an unfamiliar country for {a}",
    "impossible_travel": "Potentially impossible travel for {a}",
    "ml_anomaly": "Anomalous login pattern for {a}",
}
FLOORS = {"repeated_failures": 40, "brute_force": 65, "password_spraying": 70, "multi_source": 60, "suspicious_success": 75}


def _upsert(db: Session, ev: LoginEvent, cfg: DetectionSettings, *, itype: str, key: str, accounts: list, ips: list,
            evidence: list, risk: int, reason: str, out: list) -> None:
    risk = max(risk, FLOORS.get(itype, 0))
    risk = min(100, risk)
    sev = severity_for(risk, cfg)
    cutoff = ev.created_at - timedelta(minutes=cfg.dedup_window_minutes)
    existing = db.scalars(select(Incident).where(
        Incident.dedup_key == key, Incident.is_demo == ev.is_demo, Incident.status.in_(("new", "investigating")),
        Incident.last_seen >= cutoff).order_by(Incident.last_seen.desc())).first()
    if existing:
        escalated = _SEV[sev] > _SEV[existing.severity]
        existing.event_count += 1
        existing.last_seen = max(existing.last_seen, ev.created_at)
        existing.updated_at = ev.created_at
        existing.accounts = sorted(set(existing.accounts) | set(accounts))
        existing.ips = sorted(set(existing.ips) | set(ips))
        existing.evidence = evidence
        existing.risk_score = max(existing.risk_score, risk)
        if escalated:
            existing.severity = sev
        if existing.type != itype and itype == "brute_force":  # upgrade repeated_failures -> brute_force
            existing.type, existing.recommended_response = itype, RESPONSES[itype]
            existing.title = TITLES[itype].format(a=accounts[0] if accounts else "?", i=ips[0] if ips else "?")
            escalated = True
        db.flush()
        if escalated:
            notify_incident(db, existing, cfg, f"Incident escalated to {existing.severity}.")
        out.append(existing)
        return
    inc = Incident(type=itype, severity=sev, status="new", risk_score=risk,
                   title=TITLES[itype].format(a=accounts[0] if accounts else "unknown account", i=ips[0] if ips else "unknown IP"),
                   accounts=sorted(set(accounts)), ips=sorted(set(ips)), evidence=evidence,
                   recommended_response=RESPONSES[itype], dedup_key=key, event_count=1,
                   first_seen=ev.created_at, last_seen=ev.created_at, is_demo=ev.is_demo,
                   created_at=ev.created_at, updated_at=ev.created_at)
    db.add(inc)
    db.flush()
    notify_incident(db, inc, cfg, reason)
    out.append(inc)


def evaluate_incidents(db: Session, ev: LoginEvent, f: dict, cfg: DetectionSettings) -> list[Incident]:
    """Called after the event row exists. Opens or updates incidents. Wording stays 'possible':
    unusual is not the same as malicious."""
    out: list[Incident] = []
    acct, ip = ev.account_identifier, ev.ip
    win = f"{cfg.failed_window_minutes} min"

    if not ev.success:
        n = f.get("failed_attempts", 0)
        if n >= cfg.failed_threshold:
            itype = "brute_force" if n >= cfg.brute_force_threshold else "repeated_failures"
            _upsert(db, ev, cfg, itype=itype, key=f"acct:{acct}", accounts=[acct], ips=[ip], risk=ev.risk_score,
                    evidence=[{"label": "Failed attempts", "detail": f"{n} on this account in {win}"},
                              {"label": "Distinct source IPs", "detail": str(f.get("account_distinct_ips", 1))},
                              {"label": "Latest source", "detail": ip}],
                    reason=f"{n} failed logins on {acct} in {win}.", out=out)
        d = f.get("ip_distinct_accounts", 0)
        if d >= cfg.spray_account_threshold:
            _upsert(db, ev, cfg, itype="password_spraying", key=f"spray:{ip}", accounts=[acct], ips=[ip], risk=ev.risk_score,
                    evidence=[{"label": "Accounts targeted by this IP", "detail": f"{d} in {cfg.spray_window_minutes} min"},
                              {"label": "Attempts from this IP", "detail": f"{f.get('ip_attempts', 0)} in {win}"}],
                    reason=f"{ip} failed against {d} accounts.", out=out)
        m = f.get("account_distinct_ips", 0)
        if m >= cfg.multi_source_threshold:
            _upsert(db, ev, cfg, itype="multi_source", key=f"multi:{acct}", accounts=[acct], ips=[ip], risk=ev.risk_score,
                    evidence=[{"label": "Distinct IPs failing against the account", "detail": f"{m} in {win}"}],
                    reason=f"{m} IPs failed against {acct}.", out=out)
        return out

    sigs = {s["key"] for s in ev.signals}
    if "success_after_failures" in sigs:
        _upsert(db, ev, cfg, itype="suspicious_success", key=f"ssaf:{acct}", accounts=[acct], ips=[ip], risk=ev.risk_score,
                evidence=[{"label": "Failures before success", "detail": f"{f.get('failed_attempts', 0)} in {win}"},
                          {"label": "Source", "detail": f"{ip} ({ev.browser} on {ev.os})"}],
                reason=f"Successful login on {acct} after repeated failures.", out=out)
    if ev.risk_score >= cfg.risk_medium_min:  # context signals need real weight before they open an incident
        if "impossible_travel" in sigs:
            _upsert(db, ev, cfg, itype="impossible_travel", key=f"travel:{acct}", accounts=[acct], ips=[ip], risk=ev.risk_score,
                    evidence=[{"label": "Distance", "detail": f"{f['distance_km']:.0f} km"},
                              {"label": "Elapsed", "detail": f"{f['hours_since_prev']:.1f} h"},
                              {"label": "Implied speed", "detail": f"{f['speed_kmh']:.0f} km/h"},
                              {"label": "Now", "detail": f"{ev.city or ''} {ev.country or ''}".strip()}],
                    reason="Two logins are too far apart for the elapsed time.", out=out)
        elif "new_country" in sigs:
            _upsert(db, ev, cfg, itype="unusual_location", key=f"loc:{acct}", accounts=[acct], ips=[ip], risk=ev.risk_score,
                    evidence=[{"label": "Country", "detail": ev.country or "unknown"},
                              {"label": "Previously seen countries", "detail": str(f.get("known_countries", 0))}],
                    reason=f"First login from {ev.country} for {acct}.", out=out)
        if "new_device" in sigs:
            _upsert(db, ev, cfg, itype="unfamiliar_device", key=f"dev:{acct}", accounts=[acct], ips=[ip], risk=ev.risk_score,
                    evidence=[{"label": "Device", "detail": f"{ev.browser} on {ev.os}"},
                              {"label": "Known devices for account", "detail": str(f.get("known_devices", 0))}],
                    reason=f"Unfamiliar device ({ev.browser} on {ev.os}) for {acct}.", out=out)
        if ev.ml_flagged and (ev.ml_normalized or 0) >= 0.6:
            _upsert(db, ev, cfg, itype="ml_anomaly", key=f"ml:{acct}", accounts=[acct], ips=[ip], risk=ev.risk_score,
                    evidence=[{"label": "Anomaly score (normalised)", "detail": f"{ev.ml_normalized:.2f}"},
                              {"label": "Rule signals", "detail": ", ".join(sorted(sigs - {'ml_anomaly'})) or "none"}],
                    reason="The anomaly detector rated this login as unusual.", out=out)
    return out
