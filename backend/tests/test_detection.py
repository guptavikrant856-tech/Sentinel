from datetime import timedelta

import pytest
from sqlalchemy import select

from app.ml import isolation
from app.models import Incident, LoginEvent, Notification, User
from app.security import hash_password
from app.services import geo as geo_service
from app.services import notify
from app.services.pipeline import process_login
from app.services.risk import score_login
from app.services.settings_service import DetectionSettings
from app.util import haversine_km, utcnow

CHROME = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/124.0 Safari/537.36"
FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0"
AUSTIN = geo_service.Geo(True, "United States", "Austin", 30.27, -97.74, "test")
LONDON = geo_service.Geo(True, "United Kingdom", "London", 51.51, -0.13, "test")
SYDNEY = geo_service.Geo(True, "Australia", "Sydney", -33.87, 151.21, "test")


def mkuser(db, email="amy@corp.test"):
    u = User(name="Amy", email=email, password_hash=hash_password("x" * 12), role="user")
    db.add(u)
    db.commit()
    return u


def login(db, user, *, ok=True, ip="198.51.100.10", ua=CHROME, token=None, now=None, geo=None, ident=None):
    return process_login(db, user=user, identifier=ident or user.email, ip=ip, user_agent=ua, success=ok,
                         device_token=token, now=now, geo=geo or geo_service.Geo(False))


def test_normal_login_scores_low_and_creates_no_incident(db):
    u = mkuser(db)
    r = login(db, u)
    assert r["risk"]["score"] == 0 and r["risk"]["level"] == "low" and r["incidents"] == []
    again = login(db, u, token=r["device_token"], now=utcnow() + timedelta(hours=2))
    assert again["risk"]["score"] == 0


def test_repeated_failures_open_one_deduplicated_incident(db):
    u = mkuser(db)
    t0 = utcnow()
    for i in range(12):
        login(db, u, ok=False, ip="198.51.100.20", now=t0 + timedelta(seconds=i * 10))
    incs = db.scalars(select(Incident)).all()
    assert len(incs) == 1, "repeats must update the same incident"
    inc = incs[0]
    assert inc.type == "brute_force" and inc.status == "new" and inc.event_count >= 6
    assert "possible" in inc.title.lower()
    # notifications fire on creation / escalation only, not per event
    assert db.scalars(select(Notification)).all().__len__() <= 2


def test_password_spraying_detected(db):
    users = [mkuser(db, f"u{i}@corp.test") for i in range(5)]
    t0 = utcnow()
    for i, u in enumerate(users):
        login(db, u, ok=False, ip="203.0.113.50", now=t0 + timedelta(seconds=i * 5))
    assert "password_spraying" in {i.type for i in db.scalars(select(Incident))}


def test_multiple_sources_against_one_account(db):
    u = mkuser(db)
    t0 = utcnow()
    for i in range(4):
        login(db, u, ok=False, ip=f"198.51.100.{30 + i}", now=t0 + timedelta(seconds=i * 5))
    assert "multi_source" in {i.type for i in db.scalars(select(Incident))}


def test_success_after_failures_is_flagged_but_not_called_confirmed(db):
    u = mkuser(db)
    t0 = utcnow()
    for i in range(6):
        login(db, u, ok=False, now=t0 + timedelta(seconds=i * 5))
    r = login(db, u, ok=True, now=t0 + timedelta(seconds=40))
    assert "success_after_failures" in {s["key"] for s in r["risk"]["signals"]}
    inc = db.scalars(select(Incident).where(Incident.type == "suspicious_success")).one()
    assert "confirmed" not in inc.title.lower() and inc.status == "new"


def test_new_device_is_a_signal_not_proof(db):
    u = mkuser(db)
    first = login(db, u)  # baseline device
    assert not first["event"].is_new_device
    second = login(db, u, ua=FIREFOX, token=None, now=utcnow() + timedelta(hours=1))
    assert second["event"].is_new_device
    assert any(s["key"] == "new_device" for s in second["risk"]["signals"])
    assert second["risk"]["level"] == "low"  # weight 20 < medium threshold 30
    assert second["incidents"] == []


def test_known_device_cookie_is_recognised_and_revoked_one_is_not(db):
    u = mkuser(db)
    first = login(db, u)
    ok = login(db, u, token=first["device_token"], now=utcnow() + timedelta(hours=1))
    assert not ok["event"].is_new_device
    from app.models import TrustedDevice
    dev = db.scalars(select(TrustedDevice)).first()
    assert dev.token_hash != first["device_token"] and len(dev.token_hash) == 64  # only the hash is stored
    dev.revoked = True
    db.commit()
    again = login(db, u, token=first["device_token"], now=utcnow() + timedelta(hours=2))
    assert again["event"].is_new_device


def test_missing_geolocation_is_handled_without_fabrication(db):
    u = mkuser(db)
    login(db, u)
    r = login(db, u, now=utcnow() + timedelta(hours=1))
    f = r["features"]
    assert f["geo_available"] is False and f["distance_km"] is None and not f["new_country"]
    assert r["event"].country is None and r["event"].lat is None
    assert geo_service.lookup("127.0.0.1").available is False
    assert geo_service.lookup("8.8.8.8").available is False  # no database configured in tests


def test_impossible_travel_detected_with_correct_distance(db):
    u = mkuser(db)
    now = utcnow()
    first = login(db, u, geo=LONDON, now=now - timedelta(minutes=25))
    r = login(db, u, geo=SYDNEY, ua=FIREFOX, now=now)
    keys = {s["key"] for s in r["risk"]["signals"]}
    assert "impossible_travel" in keys
    assert 16900 < r["features"]["distance_km"] < 17100
    assert "impossible_travel" in {i.type for i in r["incidents"]}
    # same trip over a long enough time is not impossible
    u2 = mkuser(db, "bo@corp.test")
    login(db, u2, geo=LONDON, now=now - timedelta(hours=30))
    slow = login(db, u2, geo=SYDNEY, now=now)
    assert "impossible_travel" not in {s["key"] for s in slow["risk"]["signals"]}


def test_haversine_known_distance():
    assert abs(haversine_km(51.5074, -0.1278, 48.8566, 2.3522) - 343.5) < 3


def test_unusual_country_alone_does_not_become_an_attack(db):
    u = mkuser(db)
    now = utcnow()
    first = login(db, u, geo=AUSTIN, now=now - timedelta(days=3))
    r = login(db, u, geo=LONDON, token=first["device_token"], now=now)
    assert r["event"].is_new_country and r["risk"]["level"] == "low" and r["incidents"] == []


@pytest.mark.parametrize("features,ml", [
    ({}, None),
    ({"success": False, "failed_attempts": 500, "ip_attempts": 900, "ip_distinct_accounts": 99, "account_distinct_ips": 99,
      "new_device": True, "device_strength": 1.0, "new_country": True, "impossible_travel": True, "distance_km": 1.0,
      "hours_since_prev": 1.0, "speed_kmh": 1.0}, 1.0),
])
def test_risk_score_is_bounded_0_to_100(features, ml):
    out = score_login(features, ml, DetectionSettings())
    assert 0 <= out["score"] <= 100


def test_max_weights_still_bounded_and_groups_capped():
    cfg = DetectionSettings(w_failed_attempts=50, w_ip_velocity=50, w_spraying=50, w_multi_source=50,
                            w_success_after_failures=50, w_new_device=50, w_new_country=50, w_impossible_travel=50,
                            w_ml_anomaly=50, cap_auth_failure=100, cap_location=100)
    f = {"success": True, "failed_attempts": 50, "ip_attempts": 50, "ip_distinct_accounts": 50, "account_distinct_ips": 50,
         "new_device": True, "device_strength": 1, "new_country": True, "country": "X", "impossible_travel": True,
         "distance_km": 9000.0, "hours_since_prev": 1.0, "speed_kmh": 9000.0}
    assert score_login(f, 1.0, cfg)["score"] == 100


def test_threshold_validation_rejects_bad_order():
    with pytest.raises(Exception):
        DetectionSettings(risk_medium_min=70, risk_high_min=60)


def test_model_unavailable_state_keeps_rules_working(db, client, admin):
    assert isolation.predict({"failed_attempts": 1}) is None
    status = admin.get("/api/ml/status").json()
    assert status["trained"] is False and status["status_text"] == "Model not trained" and status["metrics"] is None
    u = mkuser(db)
    r = login(db, u)
    assert r["ml_available"] is False and r["event"].ml_normalized is None


def test_model_trains_on_synthetic_data_labelled_and_scores_in_range(db):
    result = isolation.train(None, {"n_estimators": 60, "contamination": 0.02, "synthetic_samples": 1500})
    assert result["data_source"] == "synthetic" and result["metrics"]["labelled"] is True
    assert "synthetic" in result["metrics"]["note"].lower()
    normal = isolation.predict({"failed_attempts": 0, "ip_attempts": 1, "hour": 13, "hours_since_prev": 12, "distance_km": 3})
    odd = isolation.predict({"failed_attempts": 30, "ip_attempts": 60, "new_device": True, "new_country": True, "hour": 3,
                             "hours_since_prev": 0.5, "distance_km": 9000})
    assert 0 <= normal["normalized"] <= 1 and 0 <= odd["normalized"] <= 1
    assert odd["normalized"] > normal["normalized"]
    missing = isolation.predict({})  # missing/invalid values are imputed
    assert missing is not None and 0 <= missing["normalized"] <= 1


def test_real_data_training_reports_no_fabricated_metrics(db):
    import numpy as np
    rng = np.random.default_rng(0)
    X = isolation.synthetic_normal(400, rng)
    res = isolation.train(X, {"n_estimators": 50, "contamination": 0.02, "synthetic_samples": 1000})
    assert res["data_source"] == "real" and res["metrics"]["labelled"] is False
    assert "precision" not in res["metrics"] and "f1" not in res["metrics"]


def test_demo_and_real_events_are_never_mixed(db):
    u = mkuser(db)
    t0 = utcnow()
    for i in range(7):  # demo failures
        process_login(db, user=u, identifier=u.email, ip="198.51.100.77", user_agent=CHROME, success=False,
                      now=t0 + timedelta(seconds=i), is_demo=True)
    real = login(db, u, ok=False, ip="198.51.100.77", now=t0 + timedelta(seconds=10))
    assert real["features"]["failed_attempts"] == 1  # demo failures not counted
    assert all(i.is_demo for i in db.scalars(select(Incident)))


def test_notification_failure_is_recorded_not_hidden(db, monkeypatch):
    from app.config import config
    monkeypatch.setattr(config, "SMTP_HOST", "smtp.invalid.test")
    s = DetectionSettings(email_enabled=True, email_recipients="sec@corp.test", email_min_severity="medium")
    from app.services import settings_service
    settings_service.update_settings(db, s.model_dump())
    u = mkuser(db)
    t0 = utcnow()
    for i in range(6):
        login(db, u, ok=False, now=t0 + timedelta(seconds=i))
    n = db.scalars(select(Notification)).first()
    assert n is not None and n.email_status == "failed" and n.email_detail


def test_email_not_configured_is_reported_honestly(db):
    status, detail = notify.send_email("s", "b", ["a@b.test"])
    assert status == "not_configured"


def test_email_accepted_wording_does_not_claim_delivery(monkeypatch):
    from app.config import config
    monkeypatch.setattr(config, "SMTP_HOST", "smtp.example.test")

    class FakeSMTP:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self): pass
        def login(self, *a): pass
        def send_message(self, msg): return {}
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    status, detail = notify.send_email("s", "b", ["a@b.test"])
    assert status == "accepted" and "not confirmed" in detail
