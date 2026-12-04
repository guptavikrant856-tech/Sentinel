"""In-app notifications and optional SMTP email. Delivery is never claimed, only SMTP acceptance."""
import logging
import smtplib
from email.message import EmailMessage

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import config
from ..models import Incident, Notification, User
from .settings_service import DetectionSettings

log = logging.getLogger("sentinelai.notify")
_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def smtp_configured() -> bool:
    return bool(config.SMTP_HOST)


def send_email(subject: str, body: str, recipients: list[str]) -> tuple[str, str]:
    """Returns (status, detail). status: accepted | failed | not_configured."""
    if not smtp_configured():
        return "not_configured", "SMTP_HOST is not set"
    if not recipients:
        return "failed", "no recipients configured"
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = config.SMTP_FROM, ", ".join(recipients), subject
    msg.set_content(body)
    try:
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as s:
            if config.SMTP_STARTTLS:
                s.starttls()
            if config.SMTP_USER:
                s.login(config.SMTP_USER, config.SMTP_PASSWORD)
            refused = s.send_message(msg)
        if refused:
            return "failed", f"refused recipients: {', '.join(refused)}"
        return "accepted", "accepted by the SMTP server (delivery is not confirmed)"
    except Exception as exc:  # network, auth, TLS ...
        log.warning("email send failed: %s", exc)
        return "failed", f"{type(exc).__name__}: {str(exc)[:200]}"


def notify_incident(db: Session, incident: Incident, cfg: DetectionSettings, reason: str) -> Notification | None:
    """Create one notification per creation/escalation. Never called for plain updates, which is what
    keeps repeated events on the same incident from flooding the inbox."""
    if not cfg.notify_in_app:
        return None
    n = Notification(
        incident_id=incident.id, severity=incident.severity, is_demo=incident.is_demo,
        title=incident.title,
        body=f"{reason} Risk {incident.risk_score}/100. Accounts: {', '.join(incident.accounts[:3]) or 'n/a'}.",
        email_status="disabled",
    )
    if incident.is_demo:
        n.email_status, n.email_detail = "skipped", "demo data never sends email"
    elif cfg.email_enabled and _RANK[incident.severity] >= _RANK[cfg.email_min_severity]:
        recipients = [r.strip() for r in cfg.email_recipients.split(",") if r.strip()]
        if not recipients:
            recipients = [e for (e,) in db.execute(select(User.email).where(User.role == "admin", User.is_demo.is_(False)))]
        n.email_status, n.email_detail = send_email(
            f"[SentinelAI] {incident.severity.upper()}: {incident.title}", f"{n.body}\n\nRecommended response:\n"
            f"{incident.recommended_response}", recipients)
    db.add(n)
    return n
