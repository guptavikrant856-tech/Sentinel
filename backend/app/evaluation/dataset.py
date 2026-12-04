"""Labelled synthetic login history for the evaluation.

Why synthetic: real labelled attack data for a small application does not exist. The generator is written
independently of the detectors (it does not reuse the model's training generator) and is deterministic per seed.

Every event has a ground-truth label (1 = attacker activity, 0 = legitimate), a category and, for attacks, a campaign id.
Legitimate-but-unusual behaviour (new device, travel, VPN) is deliberately included and over-represented so the false
positives that matter most can be measured with enough samples. It is rarer in real life, which means real precision
would be lower than reported here; the report says so.

All addresses come from the reserved documentation ranges (RFC 5737). All accounts end in @example.test.
"""
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional

from ..services.geo import Geo

START = datetime(2026, 1, 5, 0, 0, 0)  # a Monday; fixed so runs are reproducible

# city: (country, lat, lon, utc offset in hours)
CITIES = {
    "Austin": ("United States", 30.27, -97.74, -6), "Toronto": ("Canada", 43.65, -79.38, -5),
    "London": ("United Kingdom", 51.51, -0.13, 0), "Frankfurt": ("Germany", 50.11, 8.68, 1),
    "Paris": ("France", 48.86, 2.35, 1), "Lagos": ("Nigeria", 6.52, 3.38, 1),
    "Dubai": ("United Arab Emirates", 25.20, 55.27, 4), "Mumbai": ("India", 19.08, 72.88, 5.5),
    "Singapore": ("Singapore", 1.35, 103.82, 8), "Tokyo": ("Japan", 35.68, 139.69, 9),
    "Sydney": ("Australia", -33.87, 151.21, 11), "São Paulo": ("Brazil", -23.55, -46.63, -3),
    "Chicago": ("United States", 41.88, -87.63, -6), "Madrid": ("Spain", 40.42, -3.70, 1),
}
HOME_CITIES = ["Austin", "Toronto", "London", "Frankfurt", "Paris", "Mumbai", "Singapore", "Sydney", "Chicago", "Madrid"]
UAS = {
    "chrome_mac": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
    "firefox_win": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "edge_win": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36 Edg/124.0",
    "safari_ios": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Version/17.4 Mobile/15E148 Safari/604.1",
    "chrome_android": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36",
    "firefox_linux": "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "chrome_win": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
}
DESKTOP = ["chrome_mac", "firefox_win", "edge_win", "chrome_win"]


@dataclass
class Ev:
    t: datetime
    email: str            # account identifier
    ip: str
    ua: str
    ok: bool
    token: Optional[str]  # device cookie the client would present
    city: str
    label: int            # 1 = attacker
    category: str
    campaign: Optional[str] = None
    unusual: bool = False  # legitimate but unfamiliar (first login on a new device / in a new country, VPN)
    ghost: bool = False    # account does not exist


@dataclass
class Dataset:
    users: list[dict] = field(default_factory=list)
    events: list[Ev] = field(default_factory=list)
    days: int = 28


def geo_of(city: str) -> Geo:
    c, lat, lon, _ = CITIES[city]
    return Geo(True, c, city, lat, lon, "synthetic-eval")


def _utc(local_day: int, local_hour: float, offset: float) -> datetime:
    return START + timedelta(days=local_day, hours=local_hour - offset)


class _Ips:
    """Unique documentation-range addresses by role."""
    def __init__(self):
        self.n = {"home": 0, "carrier": 0, "away": 0, "attack": 0, "vpn": 0}

    def next(self, role: str) -> str:
        i = self.n[role]
        self.n[role] += 1
        block = {"home": "198.51.100", "carrier": "203.0.113", "away": "203.0.113", "attack": "192.0.2", "vpn": "203.0.113"}[role]
        base = {"home": 1, "carrier": 1, "away": 120, "attack": 1, "vpn": 200}[role]
        if role in ("home", "attack"):
            return f"{block}.{base + i % 250}"
        return f"{block}.{base + i % 55}"


def generate(seed: int, n_users: int = 40, days: int = 28, *, p_new_device: float = 0.55, p_trip: float = 0.45,
             p_vpn: float = 0.35, attack_rate: float = 1.0) -> Dataset:
    rng = random.Random(seed)
    ips = _Ips()
    ds = Dataset(days=days)
    ev: list[Ev] = ds.events

    # ---- users and their ordinary behaviour
    for i in range(n_users):
        city = rng.choice(HOME_CITIES)
        email = f"user{seed}{i:03d}@example.test"
        u = {"email": email, "name": f"User {seed}-{i:03d}", "city": city, "offset": CITIES[city][3],
             "ua": rng.choice(DESKTOP), "start": rng.randint(7, 10), "end": rng.randint(16, 19),
             "home_ip": ips.next("home"), "phone": rng.random() < 0.5, "carrier_ip": ips.next("carrier"),
             "phone_ua": rng.choice(["safari_ios", "chrome_android"]), "rate": rng.choice([2, 3, 3, 4, 5])}
        u["token"] = f"{email}-dev0"
        u["phone_token"] = f"{email}-phone"
        ds.users.append(u)

    last_login: dict[str, list[Ev]] = {u["email"]: [] for u in ds.users}

    for u in ds.users:
        d_new = rng.randint(3, days - 2) if rng.random() < p_new_device else None
        d_new_foreign_net = rng.random() < 0.5
        trip = None
        if rng.random() < p_trip:
            length = rng.randint(3, 6)
            start = rng.randint(2, days - length - 1)
            dest = rng.choice([c for c in CITIES if CITIES[c][0] != CITIES[u["city"]][0]])
            trip = {"start": start, "end": start + length, "dest": dest, "ip": ips.next("away"),
                    "new_device": rng.random() < 0.3, "token": f"{u['email']}-trip"}
        vpn_days = set(rng.sample(range(1, days), rng.randint(1, 3))) if rng.random() < p_vpn else set()
        cur_ua, cur_token = u["ua"], u["token"]
        trip_seen = False
        new_dev_seen = False

        for d in range(days):
            weekday = (START + timedelta(days=d)).weekday() < 5
            n = u["rate"] + rng.randint(-1, 1) if weekday else (rng.randint(1, 2) if rng.random() < 0.3 else 0)
            for k in range(max(n, 0)):
                in_trip = bool(trip and trip["start"] <= d < trip["end"])
                city = trip["dest"] if in_trip else u["city"]
                off = CITIES[city][3]
                hour = rng.uniform(u["start"], u["end"])
                ua, token, ip, unusual, cat = cur_ua, cur_token, u["home_ip"], False, "normal"
                if in_trip:
                    ip, cat = trip["ip"], "legit_travel"
                    if trip["new_device"]:
                        ua, token = "chrome_win" if cur_ua != "chrome_win" else "edge_win", trip["token"]
                    if not trip_seen:
                        unusual, trip_seen = True, True
                elif u["phone"] and rng.random() < 0.15:
                    ua, token, ip = u["phone_ua"], u["phone_token"], u["carrier_ip"]
                if d_new is not None and d >= d_new and not in_trip:
                    # the user replaced their computer on day d_new
                    new_ua = "firefox_linux" if cur_ua != "firefox_linux" else "chrome_win"
                    if ua == cur_ua:
                        ua, token = new_ua, f"{u['email']}-dev1"
                    if ua == new_ua and not new_dev_seen:
                        cat, unusual, new_dev_seen = "legit_new_device", True, True
                        if d_new_foreign_net:
                            ip = ips.next("carrier")  # first sign-in from a cafe/office network
                t = _utc(d, hour, off)
                typo = rng.random() < 0.06
                if typo:
                    for j in range(2 if rng.random() < 0.15 else 1):
                        ev.append(Ev(t - timedelta(seconds=rng.randint(15, 70) * (j + 1)), u["email"], ip, UAS[ua], False,
                                     token, city, 0, "legit_typo"))
                e = Ev(t, u["email"], ip, UAS[ua], True, token, city, 0, cat, unusual=unusual)
                ev.append(e)
                last_login[u["email"]].append(e)

            if d in vpn_days and weekday and last_login[u["email"]]:
                base = last_login[u["email"]][-1]
                if base.t.date() == (START + timedelta(days=d)).date():
                    exit_city = rng.choice([c for c in CITIES if CITIES[c][0] != CITIES[u["city"]][0]])
                    for j in range(rng.randint(1, 3)):
                        ev.append(Ev(base.t + timedelta(minutes=rng.randint(5, 50) + 20 * j), u["email"], ips.next("vpn"),
                                     base.ua, True, base.token, exit_city, 0, "legit_vpn", unusual=(j == 0)))

    ev.sort(key=lambda e: e.t)
    _attacks(ds, rng, ips, attack_rate, last_login)
    ds.events.sort(key=lambda e: e.t)
    return ds


def _far_city(rng, home: str) -> str:
    far = [c for c in CITIES if CITIES[c][0] != CITIES[home][0]]
    return rng.choice(far)


def _attacks(ds: Dataset, rng: random.Random, ips: _Ips, rate: float, last_login: dict) -> None:
    ev = ds.events
    users = ds.users
    by_email = {u["email"]: u for u in users}
    weeks = ds.days / 7
    plan = [("brute_force", 3), ("spraying", 2), ("distributed", 2), ("stuffing_success", 5), ("takeover_odd_hour", 5),
            ("impossible_travel_attack", 4), ("low_and_slow", 2)]
    cid = 0
    for kind, per_week in plan:
        for _ in range(max(1, round(per_week * weeks * rate))):
            cid += 1
            camp = f"{kind}-{cid}"
            u = rng.choice(users)
            day = rng.randint(1, ds.days - 1)
            a_city = _far_city(rng, u["city"])
            a_ip, tok = ips.next("attack"), f"atk-{camp}"
            ua = UAS["firefox_linux"]

            def add(t, email, ok, ip=a_ip, city=a_city, ghost=False, cat=kind, token=tok, ua_=ua):
                ev.append(Ev(t, email, ip, ua_, ok, token, city, 1, cat, campaign=camp, ghost=ghost))

            if kind == "brute_force":
                t = _utc(day, rng.uniform(0, 24), 0)
                n = rng.randint(12, 30)
                for i in range(n):
                    add(t + timedelta(seconds=i * rng.randint(5, 20)), u["email"], False)
                if rng.random() < 0.4:
                    add(t + timedelta(seconds=n * 20), u["email"], True)
            elif kind == "spraying":
                t = _utc(day, rng.uniform(0, 24), 0)
                victims = rng.sample(users, rng.randint(6, 12))
                emails = [v["email"] for v in victims]
                k = 0
                for rnd in range(2):
                    for em in emails + ["svc.backup@example.test", "admin@example.test"]:
                        add(t + timedelta(seconds=k * rng.randint(6, 10)), em, False, ghost=em.startswith(("svc", "admin")))
                        k += 1
            elif kind == "distributed":
                t = _utc(day, rng.uniform(0, 24), 0)
                pool = [ips.next("attack") for _ in range(rng.randint(4, 6))]
                for i, ipx in enumerate(pool):
                    for j in range(rng.randint(2, 3)):
                        add(t + timedelta(seconds=i * 20 + j * 7), u["email"], False, ip=ipx)
                if rng.random() < 0.3:
                    add(t + timedelta(seconds=len(pool) * 30), u["email"], True, ip=pool[0])
            elif kind == "stuffing_success":
                # valid credentials from another country, first try, new device
                t = _utc(day, rng.uniform(0, 24), 0)
                for j in range(rng.randint(1, 3)):
                    add(t + timedelta(minutes=j * rng.randint(30, 120)), u["email"], True)
            elif kind == "takeover_odd_hour":
                # valid credentials, new device, small hours in the victim's own city, via a residential proxy near home
                t = _utc(day, rng.uniform(1, 5), u["offset"])
                for j in range(rng.randint(1, 2)):
                    add(t + timedelta(minutes=j * rng.randint(20, 90)), u["email"], True, ip=ips.next("away"), city=u["city"])
            elif kind == "impossible_travel_attack":
                anchors = [e for e in last_login[u["email"]] if e.ok and e.t.day == (START + timedelta(days=day)).day]
                if not anchors:
                    anchors = last_login[u["email"]][-1:] or []
                if not anchors:
                    continue
                base = rng.choice(anchors)
                add(base.t + timedelta(minutes=rng.randint(15, 90)), u["email"], True)
            elif kind == "low_and_slow":
                t = _utc(day, rng.uniform(0, 24), 0)
                for i in range(rng.randint(4, 5)):
                    add(t + timedelta(minutes=i * rng.randint(6, 9)), u["email"], False)
