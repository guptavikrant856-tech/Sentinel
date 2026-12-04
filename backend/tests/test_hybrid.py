import numpy as np

from app.evaluation import dataset
from app.evaluation.metrics import Arrays, campaign_stats, pick_threshold, prf, summarize, wilson
from app.services import detectors
from app.services.settings_service import DetectionSettings

BASE = dict(success=True, failed_attempts=0, ip_attempts=1, ip_distinct_accounts=0, account_distinct_ips=0, new_device=True,
            device_strength=1.0, known_devices=2, known_network=False, new_country=False, hour=14.0, hours_since_prev=20.0,
            distance_km=5.0, speed_kmh=1.0, impossible_travel=False, geo_available=True, known_countries=1)
PLAIN = DetectionSettings(known_network_discount=0.0, ml_typical_discount=0.0)
CFG = DetectionSettings()


def test_known_network_discounts_new_device():
    a = detectors.rule_based({**BASE}, CFG)["score"]
    b = detectors.rule_based({**BASE, "known_network": True}, CFG)["score"]
    assert 0 < b < a


def test_discount_off_gives_no_change():
    assert detectors.rule_based({**BASE, "known_network": True}, PLAIN)["score"] == detectors.rule_based(BASE, PLAIN)["score"]


def test_known_network_never_discounts_failures():
    f = {**BASE, "success": False, "failed_attempts": 8, "new_device": False, "known_network": True}
    assert detectors.rule_based(f, CFG)["score"] == detectors.rule_based(f, PLAIN)["score"]


def test_ml_alone_cannot_reach_medium():
    f = {**BASE, "new_device": False, "device_strength": 0.0}
    h = detectors.hybrid(f, CFG, {"raw": -0.7, "normalized": 1.0, "flagged": True})
    assert h["score"] < CFG.risk_medium_min


def test_typical_model_score_lowers_context_only_signals():
    f = {**BASE, "new_country": True}
    hi = detectors.hybrid(f, CFG, {"raw": -0.5, "normalized": 0.5, "flagged": False})["score"]
    lo = detectors.hybrid(f, CFG, {"raw": -0.4, "normalized": 0.05, "flagged": False})["score"]
    assert lo < hi


def test_typical_model_does_not_lower_impossible_travel():
    f = {**BASE, "impossible_travel": True, "distance_km": 9000.0, "speed_kmh": 3000.0}
    a = detectors.hybrid(f, CFG, {"raw": -0.4, "normalized": 0.05, "flagged": False})["score"]
    b = detectors.hybrid(f, PLAIN, {"raw": -0.4, "normalized": 0.05, "flagged": False})["score"]
    assert a == b


def test_detect_returns_all_variants():
    d = detectors.detect(BASE, CFG, use_ml=False)
    assert set(d) >= {"rule", "ml", "hybrid"} and d["ml"] is None


def test_metrics_basics():
    assert np.allclose(prf(8, 2, 2), (0.8, 0.8, 0.8))
    assert prf(0, 0, 0) == (0.0, 0.0, 0.0)
    lo, hi = wilson(50, 100)
    assert lo < 0.5 < hi and wilson(0, 0) is None


def _arrays():
    return Arrays(label=np.array([1, 1, 0, 0, 0, 0]), unusual=np.array([0, 0, 1, 0, 0, 0], bool),
                  category=np.array(["a"] * 6), campaign=np.array(["x:brute-1", "x:brute-1", "", "", "", ""]),
                  t=np.array([0, 10, 20, 30, 40, 50.0]), phase=np.array(["test"] * 6))


def test_summarize_and_campaigns():
    A = _arrays()
    s = summarize(A, np.arange(6), np.array([0, 1, 1, 0, 0, 0]))
    assert (s["tp"], s["fp"], s["fn"], s["tn"]) == (1, 1, 1, 3) and s["unusual_fpr"] == 1.0
    c = campaign_stats(A, np.arange(6), np.array([0, 1, 0, 0, 0, 0]))
    assert c["campaign_recall"] == 1.0 and c["median_ttd_s"] == 10.0


def test_pick_threshold_respects_unusual_cap():
    A = _arrays()
    scores = np.array([90, 40, 50, 10, 10, 10.0])
    assert pick_threshold(A, np.arange(6), scores, [30.0, 60.0], 0.0) == 60.0


def test_dataset_is_deterministic_and_labelled():
    a, b = dataset.generate(3, 12, 10), dataset.generate(3, 12, 10)
    assert [(e.email, e.t, e.label) for e in a.events] == [(e.email, e.t, e.label) for e in b.events]
    assert any(e.label for e in a.events) and any(e.unusual for e in a.events)


def test_evaluation_api(admin):
    r = admin.get("/api/evaluation")
    assert r.status_code == 200 and "current_threshold" in r.json()
    assert admin.post("/api/evaluation/apply-threshold", json={"threshold": 45}).status_code == 200
    assert admin.get("/api/settings").json()["settings"]["risk_medium_min"] == 45
    assert admin.post("/api/evaluation/apply-threshold", json={"threshold": 0}).status_code == 422
