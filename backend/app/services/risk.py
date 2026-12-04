"""Risk scoring engine.

score = clamp(round(sum(group_totals)), 0, 100)

Each signal has a strength in [0, 1] and a weight (points at full strength).
Signals that measure related things are grouped; inside a group the strongest signal counts in full,
the others at 50 %, and the group total is capped. This limits double counting (e.g. many failures
from many IPs). The ML output is normalised to [0, 1] first and enters as one more signal; it is a
relative rarity measure against training data, never an attack probability.
"""
from typing import Optional

from .settings_service import DetectionSettings, level_for

# The model "sees the rest of the login as typical" when its normalised score is below this value.
ML_TYPICAL_BELOW = 0.15
CONTEXT_SIGNALS = ("new_device", "new_country")
HARD_SIGNALS = ("failed_attempts", "ip_velocity", "spraying", "multi_source", "success_after_failures", "impossible_travel")

SIGNALS = {
    # key: (label, group, weight attribute)
    "failed_attempts": ("Repeated failed attempts", "auth_failure", "w_failed_attempts"),
    "ip_velocity": ("High attempt rate from one IP", "auth_failure", "w_ip_velocity"),
    "spraying": ("One IP failing against many accounts", "auth_failure", "w_spraying"),
    "multi_source": ("Many IPs failing against one account", "auth_failure", "w_multi_source"),
    "success_after_failures": ("Success after a run of failures", "auth_failure", "w_success_after_failures"),
    "new_country": ("Unfamiliar country", "location", "w_new_country"),
    "impossible_travel": ("Potentially impossible travel", "location", "w_impossible_travel"),
    "new_device": ("Unfamiliar device", "device", "w_new_device"),
    "ml_anomaly": ("Anomaly detector output", "ml", "w_ml_anomaly"),
}


def _strengths(f: dict, ml_norm: Optional[float], cfg: DetectionSettings) -> dict[str, tuple[float, str]]:
    out: dict[str, tuple[float, str]] = {}
    n = f.get("failed_attempts", 0)
    if n >= 2 or (n >= 1 and not f.get("success", True)):
        out["failed_attempts"] = (min(1.0, n / cfg.failed_threshold),
                                  f"{n} failed attempt(s) on this account in the last {cfg.failed_window_minutes} min "
                                  f"(threshold {cfg.failed_threshold}).")
    ipn = f.get("ip_attempts", 0)
    if ipn >= 3:
        out["ip_velocity"] = (min(1.0, ipn / cfg.ip_attempt_threshold),
                              f"{ipn} attempts from this IP in the last {cfg.failed_window_minutes} min "
                              f"(threshold {cfg.ip_attempt_threshold}).")
    d = f.get("ip_distinct_accounts", 0)
    if d >= 2:
        out["spraying"] = (min(1.0, d / cfg.spray_account_threshold),
                           f"This IP failed against {d} different accounts in the last {cfg.spray_window_minutes} min "
                           f"(threshold {cfg.spray_account_threshold}).")
    m = f.get("account_distinct_ips", 0)
    if m >= 2:
        out["multi_source"] = (min(1.0, m / cfg.multi_source_threshold),
                               f"{m} different IPs failed against this account in the last "
                               f"{cfg.failed_window_minutes} min (threshold {cfg.multi_source_threshold}).")
    if f.get("success") and f.get("failed_attempts", 0) >= cfg.failed_threshold:
        out["success_after_failures"] = (1.0, f"Login succeeded after {f['failed_attempts']} recent failures. "
                                              "This can mean a guessed password or a user who finally typed it correctly.")
    if f.get("new_country"):
        out["new_country"] = (1.0, f"First login from {f.get('country') or 'this country'} for this account. "
                                   "Travel, VPNs and mobile carriers can cause this.")
    if f.get("impossible_travel"):
        out["impossible_travel"] = (1.0, f"{f['distance_km']:.0f} km from the previous login in "
                                         f"{f['hours_since_prev']:.1f} h implies {f['speed_kmh']:.0f} km/h "
                                         f"(limit {cfg.impossible_speed_kmh}). Geolocation can be wrong, especially behind a VPN.")
    nd = f.get("device_strength", 0.0)
    if nd > 0:
        text = ("This device was not recognised for the account."
                if nd >= 1.0 else "This device is known but has not yet reached trusted status.")
        if f.get("new_device") and f.get("known_network") and cfg.known_network_discount > 0:
            nd *= 1.0 - cfg.known_network_discount
            text += (f" It signed in from a network this account already uses from a trusted device, so the signal "
                     f"is reduced by {cfg.known_network_discount:.0%}.")
        out["new_device"] = (nd, text)
    if ml_norm is not None and ml_norm > 0.05:
        out["ml_anomaly"] = (float(ml_norm), f"Isolation Forest rates this login as unusual compared with training "
                                             f"data (normalised {ml_norm:.2f}; not a probability of attack).")
    # Model-side false-positive control: when nothing but unfamiliar context fired and the model rates the rest of
    # the login as typical, the context signals are discounted. Failure patterns and impossible travel are never discounted.
    if (ml_norm is not None and ml_norm < ML_TYPICAL_BELOW and cfg.ml_typical_discount > 0
            and not any(k in out for k in HARD_SIGNALS)):
        for k in CONTEXT_SIGNALS:
            if k in out:
                strength, text = out[k]
                out[k] = (strength * (1.0 - cfg.ml_typical_discount),
                          text + f" The model rates the rest of this login as typical, so the signal is reduced by "
                                 f"{cfg.ml_typical_discount:.0%}.")
    return out


def score_login(features: dict, ml_norm: Optional[float], cfg: DetectionSettings) -> dict:
    strengths = _strengths(features, ml_norm, cfg)
    signals = []
    for key, (strength, detail) in strengths.items():
        label, group, wattr = SIGNALS[key]
        weight = getattr(cfg, wattr)
        signals.append({"key": key, "label": label, "group": group, "strength": round(strength, 3),
                        "weight": weight, "raw_points": round(strength * weight, 2), "points": 0.0,
                        "detail": detail})
    caps = {"auth_failure": cfg.cap_auth_failure, "location": cfg.cap_location}
    total = 0.0
    for group in {s["group"] for s in signals}:
        members = sorted((s for s in signals if s["group"] == group), key=lambda s: -s["raw_points"])
        eff = [m["raw_points"] * (1.0 if i == 0 else 0.5) for i, m in enumerate(members)]
        cap = caps.get(group, max(m["weight"] for m in members))
        subtotal = sum(eff)
        scale = min(1.0, cap / subtotal) if subtotal > 0 else 1.0
        for m, e in zip(members, eff):
            m["points"] = round(e * scale, 2)
        total += subtotal * scale
    score = int(max(0, min(100, round(total))))
    signals = [s for s in signals if s["points"] > 0]
    signals.sort(key=lambda s: -s["points"])
    return {"score": score, "level": level_for(score, cfg), "signals": signals}
