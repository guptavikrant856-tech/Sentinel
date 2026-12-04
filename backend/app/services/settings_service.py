"""Detection settings: defaults, server-side validation, persistence."""
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy.orm import Session

from ..models import Setting
from ..util import utcnow

KEY = "detection"


class DetectionSettings(BaseModel):
    # windows
    failed_window_minutes: int = Field(5, ge=1, le=120)
    spray_window_minutes: int = Field(15, ge=1, le=240)
    dedup_window_minutes: int = Field(60, ge=5, le=1440)
    # thresholds
    failed_threshold: int = Field(5, ge=2, le=100)
    brute_force_threshold: int = Field(10, ge=3, le=500)
    ip_attempt_threshold: int = Field(10, ge=3, le=500)
    spray_account_threshold: int = Field(4, ge=2, le=50)
    multi_source_threshold: int = Field(3, ge=2, le=50)
    impossible_speed_kmh: int = Field(900, ge=200, le=3000)
    impossible_min_distance_km: int = Field(300, ge=50, le=5000)
    # risk categories
    risk_medium_min: int = Field(30, ge=1, le=98)
    risk_high_min: int = Field(60, ge=2, le=99)
    risk_critical_min: int = Field(85, ge=3, le=100)
    # weights (points when a signal is at full strength)
    w_failed_attempts: int = Field(25, ge=0, le=50)
    w_ip_velocity: int = Field(15, ge=0, le=50)
    w_spraying: int = Field(20, ge=0, le=50)
    w_multi_source: int = Field(15, ge=0, le=50)
    w_success_after_failures: int = Field(25, ge=0, le=50)
    w_new_device: int = Field(20, ge=0, le=50)
    w_new_country: int = Field(20, ge=0, le=50)
    w_impossible_travel: int = Field(35, ge=0, le=50)
    w_ml_anomaly: int = Field(20, ge=0, le=50)
    cap_auth_failure: int = Field(50, ge=10, le=100)
    cap_location: int = Field(45, ge=10, le=100)
    # notifications
    notify_in_app: bool = True
    email_enabled: bool = False
    email_recipients: str = Field("", max_length=500)
    email_min_severity: Literal["medium", "high", "critical"] = "high"
    # model
    ml_enabled: bool = True
    ml_contamination: float = Field(0.02, ge=0.001, le=0.2)
    ml_n_estimators: int = Field(150, ge=50, le=500)
    ml_synthetic_samples: int = Field(6000, ge=1000, le=50000)
    ml_min_real_events: int = Field(500, ge=100, le=100000)
    # false-positive controls (see EVALUATION.md)
    known_network_discount: float = Field(0.5, ge=0.0, le=0.9)
    ml_typical_discount: float = Field(0.3, ge=0.0, le=0.8)
    # trusted devices
    trust_after_logins: int = Field(3, ge=1, le=20)
    first_device_trusted: bool = True

    @field_validator("email_recipients")
    @classmethod
    def _recipients(cls, v: str) -> str:
        items = [x.strip() for x in v.split(",") if x.strip()]
        for it in items:
            if "@" not in it or " " in it or len(it) > 254:
                raise ValueError(f"'{it}' is not a valid email address")
        return ", ".join(items)

    @model_validator(mode="after")
    def _order(self):
        if not (self.risk_medium_min < self.risk_high_min < self.risk_critical_min <= 100):
            raise ValueError("Risk thresholds must satisfy medium < high < critical <= 100")
        if self.brute_force_threshold < self.failed_threshold:
            raise ValueError("brute_force_threshold must be >= failed_threshold")
        return self


def get_settings(db: Session) -> DetectionSettings:
    row = db.get(Setting, KEY)
    data = row.value if row else {}
    try:
        return DetectionSettings(**data)
    except Exception:
        return DetectionSettings()


def update_settings(db: Session, patch: dict) -> DetectionSettings:
    current = get_settings(db).model_dump()
    current.update(patch)
    new = DetectionSettings(**current)  # raises ValidationError on bad input
    row = db.get(Setting, KEY)
    if row:
        row.value = new.model_dump()
        row.updated_at = utcnow()
    else:
        db.add(Setting(key=KEY, value=new.model_dump()))
    db.commit()
    return new


def level_for(score: int, cfg: DetectionSettings) -> str:
    if score >= cfg.risk_high_min:
        return "high"
    if score >= cfg.risk_medium_min:
        return "medium"
    return "low"


def severity_for(score: int, cfg: DetectionSettings) -> str:
    if score >= cfg.risk_critical_min:
        return "critical"
    return level_for(score, cfg)
