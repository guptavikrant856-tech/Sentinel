"""Detection Lab: deterministic, clearly synthetic scenarios against the app's own demo accounts.

Everything created here has is_demo=True, uses fictional @example.test accounts and RFC 5737
documentation IP ranges, and goes through the same pipeline as real logins. No network traffic is generated.
"""
import random
import uuid
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..models import Incident, LoginEvent, Notification, TrustedDevice, User
from ..serializers import incident_out
from ..util import iso, utcnow
from .geo import Geo
from .pipeline import process_login

UA = {
    "chrome_mac": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "firefox_win": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "edge_win": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 Edg/124.0",
    "safari_ios": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    "firefox_linux": "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
}
PLACES = {  # synthetic location labels for demo events
    "Austin": ("United States", 30.27, -97.74), "Frankfurt": ("Germany", 50.11, 8.68),
    "London": ("United Kingdom", 51.51, -0.13), "Mumbai": ("India", 19.08, 72.88),
    "São Paulo": ("Brazil", -23.55, -46.63), "Sydney": ("Australia", -33.87, 151.21),
    "Lagos": ("Nigeria", 6.52, 3.38), "Singapore": ("Singapore", 1.35, 103.82),
}


def geo_for(city: str) -> Geo:
    c, lat, lon = PLACES[city]
    return Geo(True, c, city, lat, lon, "synthetic-demo")


CAST = [  # email, name, home city, home ip, primary UA
    ("alice.morgan@example.test", "Alice Morgan", "Austin", "198.51.100.11", "chrome_mac"),
    ("bob.keller@example.test", "Bob Keller", "Frankfurt", "198.51.100.24", "firefox_win"),
    ("carol.ng@example.test", "Carol Ng", "London", "203.0.113.31", "edge_win"),
    ("dev.patel@example.test", "Dev Patel", "Mumbai", "203.0.113.48", "chrome_mac"),
    ("erin.costa@example.test", "Erin Costa", "São Paulo", "192.0.2.57", "firefox_win"),
    ("frank.ito@example.test", "Frank Ito", "Austin", "192.0.2.66", "chrome_mac"),
]
BY_EMAIL = {c[0]: c for c in CAST}
# Spray victims are separate accounts so scenarios do not contaminate each other's detection windows.
SPRAY_TARGETS = [(f"staff.{i:02d}@example.test", f"Staff {i:02d}") for i in range(1, 7)]
GHOST_TARGETS = ["svc.backup@example.test", "admin@example.test"]

SCENARIOS = [
    {"id": "failed_burst", "title": "Repeated failed logins",
     "description": "11 failures against one account from one IP in about four minutes, then a success from the same unrecognised device."},
    {"id": "password_spraying", "title": "Password spraying",
     "description": "One IP tries two passwords each against eight accounts (two of them do not exist)."},
    {"id": "new_device", "title": "Login from a new device",
     "description": "A known user signs in from their usual city on a browser and device the account has never used."},
    {"id": "unfamiliar_location", "title": "Unfamiliar location",
     "description": "A user signs in from a country they have not used before, on a new device."},
    {"id": "impossible_travel", "title": "Impossible travel",
     "description": "A London sign-in is followed 25 minutes later by one from Sydney on a new device."},
    {"id": "anomalous_combo", "title": "Anomalous feature combination",
     "description": "A dormant account signs in at 03:xx UTC from a new device after two failures. Rule signals are modest; the model adds its view if trained."},
]


def ensure_user(db: Session, email: str, name: str) -> User:
    u = db.scalar(select(User).where(User.email == email))
    if u:
        return u
    u = User(name=name, email=email, password_hash="!demo-account-cannot-sign-in", role="user", is_demo=True)
    db.add(u)
    db.flush()
    return u


def _login(db, email, *, ip, ua, ok, now, token, geo, name=None, ident=None):
    user = db.scalar(select(User).where(User.email == email))
    if user is None and email in BY_EMAIL:
        user = ensure_user(db, email, BY_EMAIL[email][1])
    return process_login(db, user=user, identifier=ident or email, ip=ip, user_agent=UA[ua], success=ok,
                         device_token=token, now=now, is_demo=True, geo=geo, commit=False)


def clear_demo(db: Session) -> dict:
    counts = {}
    for label, model in (("notifications", Notification), ("incidents", Incident), ("events", LoginEvent),
                         ("devices", TrustedDevice), ("accounts", User)):
        counts[label] = db.execute(delete(model).where(model.is_demo.is_(True))).rowcount
    db.commit()
    return counts


def demo_counts(db: Session) -> dict:
    return {"events": db.scalar(select(func.count()).select_from(LoginEvent).where(LoginEvent.is_demo.is_(True))) or 0,
            "incidents": db.scalar(select(func.count()).select_from(Incident).where(Incident.is_demo.is_(True))) or 0,
            "accounts": db.scalar(select(func.count()).select_from(User).where(User.is_demo.is_(True))) or 0}


def generate_baseline(db: Session, days: int = 7, seed: int = 42) -> dict:
    """Deterministic week of mostly ordinary logins. Replaces existing demo data."""
    clear_demo(db)
    rng = random.Random(seed)
    now = utcnow().replace(second=0, microsecond=0)
    plan = []
    for email, name, city, ip, ua in CAST:
        ensure_user(db, email, name)
        for d in range(days, 0, -1):
            day = now - timedelta(days=d)
            if day.weekday() >= 5 and rng.random() < 0.7:
                continue
            for _ in range(rng.randint(3, 7)):
                t = day.replace(hour=rng.randint(7, 18), minute=rng.randint(0, 59))
                phone = rng.random() < 0.15
                plan.append({"t": t, "email": email, "city": city, "ip": ip, "phone": phone,
                             "ua": "safari_ios" if phone else ua, "typo": rng.random() < 0.07,
                             "token": f"demo-{email}-{'phone' if phone else 'primary'}"})
    plan.sort(key=lambda p: p["t"])
    for p in plan:
        if p["typo"]:
            _login(db, p["email"], ip=p["ip"], ua=p["ua"], ok=False, now=p["t"] - timedelta(seconds=40),
                   token=p["token"], geo=geo_for(p["city"]))
        _login(db, p["email"], ip=p["ip"], ua=p["ua"], ok=True, now=p["t"], token=p["token"], geo=geo_for(p["city"]))
    db.commit()
    return {"events_created": demo_counts(db)["events"], "accounts": len(CAST), "days": days}


def _summary(results: list[dict], title: str, note: str = "") -> dict:
    top = max(results, key=lambda r: r["risk"]["score"])
    seen: dict[int, Incident] = {}
    for r in results:
        for inc in r["incidents"]:
            seen[inc.id] = inc
    return {
        "scenario": title, "events_created": len(results), "max_risk": top["risk"]["score"],
        "max_level": top["risk"]["level"], "model_available": top["ml_available"],
        "signals": [{"label": s["label"], "points": s["points"], "detail": s["detail"]} for s in top["risk"]["signals"]],
        "incidents": [incident_out(i) for i in seen.values()],
        "notes": [n for n in (note, None if top["ml_available"] else
                              "Model not trained: the anomaly signal was not used. Rule-based detection still ran.") if n],
        "top_event_id": top["event"].id,
    }


def run_scenario(db: Session, sid: str) -> dict:
    now = utcnow().replace(microsecond=0)
    for email, name, *_ in CAST:
        ensure_user(db, email, name)
    out: list[dict] = []
    tag = uuid.uuid4().hex[:8]

    if sid == "failed_burst":
        email, home = "alice.morgan@example.test", BY_EMAIL["alice.morgan@example.test"]
        atk_ip, g = "198.51.100.201", geo_for("Lagos")
        for i in range(11):
            out.append(_login(db, email, ip=atk_ip, ua="firefox_linux", ok=False, now=now - timedelta(seconds=(11 - i) * 20),
                              token=f"demo-attacker-{tag}", geo=g))
        out.append(_login(db, email, ip=atk_ip, ua="firefox_linux", ok=True, now=now, token=f"demo-attacker-{tag}", geo=g))
        title, note = "Repeated failed logins", ""
    elif sid == "password_spraying":
        ip, g = "203.0.113.211", geo_for("Singapore")
        for em, nm in SPRAY_TARGETS:
            ensure_user(db, em, nm)
        targets = [t[0] for t in SPRAY_TARGETS] + GHOST_TARGETS
        for rnd in range(2):
            for k, email in enumerate(targets):
                t = now - timedelta(seconds=(2 - rnd) * 80 - k * 8)
                out.append(process_login(db, user=db.scalar(select(User).where(User.email == email)), identifier=email,
                                         ip=ip, user_agent=UA["firefox_linux"], success=False, device_token=None, now=t,
                                         is_demo=True, geo=g, commit=False))
        title, note = "Password spraying", ""
    elif sid == "new_device":
        email, (_, _, city, ip, _) = "frank.ito@example.test", BY_EMAIL["frank.ito@example.test"]
        out.append(_login(db, email, ip=ip, ua="edge_win", ok=True, now=now, token=f"demo-newdev-{tag}", geo=geo_for(city)))
        title, note = "Login from a new device", "A new device alone is a weak signal; expect a low-to-medium score."
    elif sid == "unfamiliar_location":
        email = "bob.keller@example.test"
        out.append(_login(db, email, ip="198.51.100.77", ua="safari_ios", ok=True, now=now, token=f"demo-travel-{tag}",
                          geo=geo_for("Lagos")))
        title, note = "Unfamiliar location", "A new country can mean travel, a VPN or a mobile carrier. It is flagged for review, not called an attack."
    elif sid == "impossible_travel":
        email = "carol.ng@example.test"
        home = BY_EMAIL[email]
        out.append(_login(db, email, ip=home[3], ua=home[4], ok=True, now=now - timedelta(minutes=25),
                          token=f"demo-{email}-primary", geo=geo_for(home[2])))
        out.append(_login(db, email, ip="192.0.2.140", ua="firefox_linux", ok=True, now=now, token=f"demo-sydney-{tag}",
                          geo=geo_for("Sydney")))
        title, note = "Impossible travel", "Geolocation is approximate; VPNs and proxies can produce the same pattern."
    elif sid == "anomalous_combo":
        email, name = "grace.okafor@example.test", "Grace Okafor"
        user = ensure_user(db, email, name)
        if not db.scalar(select(LoginEvent.id).where(LoginEvent.user_id == user.id, LoginEvent.is_demo.is_(True))):
            _login(db, email, ip="203.0.113.90", ua="chrome_mac", ok=True, now=now - timedelta(days=45),
                   token="demo-grace-primary", geo=geo_for("London"), name=name)
        at = now.replace(hour=3, minute=12, second=0)
        if at > now:
            at -= timedelta(days=1)
        for k in (2, 1):
            out.append(_login(db, email, ip="203.0.113.91", ua="edge_win", ok=False, now=at - timedelta(minutes=k),
                              token=f"demo-grace-odd-{tag}", geo=geo_for("London"), name=name))
        out.append(_login(db, email, ip="203.0.113.91", ua="edge_win", ok=True, now=at, token=f"demo-grace-odd-{tag}",
                          geo=geo_for("London"), name=name))
        title, note = "Anomalous feature combination", ""
    else:
        raise KeyError(sid)
    db.commit()
    return _summary(out, title, note)
