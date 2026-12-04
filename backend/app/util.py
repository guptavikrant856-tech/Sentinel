import math
import re
from datetime import datetime, timezone
from typing import Optional, Tuple


def utcnow() -> datetime:
    """Naive UTC timestamp (all storage is UTC)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso(dt: Optional[datetime]) -> Optional[str]:
    return None if dt is None else dt.replace(microsecond=0).isoformat() + "Z"


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def parse_user_agent(ua: Optional[str]) -> Tuple[str, str]:
    """Return (browser family, OS family). Deliberately coarse: supporting evidence only."""
    ua = ua or ""
    if re.search(r"Edg(e|A|iOS)?/", ua):
        browser = "Edge"
    elif "OPR/" in ua or "Opera" in ua:
        browser = "Opera"
    elif "Firefox/" in ua or "FxiOS" in ua:
        browser = "Firefox"
    elif "Chrome/" in ua or "CriOS" in ua:
        browser = "Chrome"
    elif "Safari/" in ua:
        browser = "Safari"
    elif "MSIE" in ua or "Trident/" in ua:
        browser = "Internet Explorer"
    elif ua:
        browser = "Other"
    else:
        browser = "Unknown"

    if "Windows" in ua:
        os_ = "Windows"
    elif "iPhone" in ua or "iPad" in ua or "iPod" in ua:
        os_ = "iOS"
    elif "Android" in ua:
        os_ = "Android"
    elif "Mac OS X" in ua or "Macintosh" in ua:
        os_ = "macOS"
    elif "CrOS" in ua:
        os_ = "ChromeOS"
    elif "Linux" in ua or "X11" in ua:
        os_ = "Linux"
    elif ua:
        os_ = "Other"
    else:
        os_ = "Unknown"
    return browser, os_


def ip_prefix(ip: str) -> str:
    """/24 for IPv4, /64 for IPv6: home and mobile addresses often change inside their block."""
    if ":" in ip:
        return ":".join(ip.split(":")[:4])
    return ".".join(ip.split(".")[:3])


_EMAILISH = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}$")


def safe_identifier(value: str) -> str:
    """Normalise a login identifier for storage. Anything that does not look like an email is
    replaced, so a password typed into the wrong field is never persisted."""
    v = (value or "").strip().lower()
    return v if _EMAILISH.match(v) and len(v) <= 254 else "[invalid-identifier]"
