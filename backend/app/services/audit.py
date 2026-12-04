from typing import Optional

from sqlalchemy.orm import Session

from ..models import AuditEvent, User


def audit(db: Session, actor: Optional[User], action: str, target: Optional[str] = None, detail: Optional[dict] = None) -> None:
    db.add(AuditEvent(actor_id=actor.id if actor else None, actor_email=actor.email if actor else None,
                      action=action, target=target, detail=detail or {}))
