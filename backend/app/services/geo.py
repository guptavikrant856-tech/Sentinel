"""IP geolocation. Never fabricates: without a configured database, real events get no location."""
import ipaddress
from dataclasses import dataclass
from functools import lru_cache
from typing import Optional

from ..config import config


@dataclass
class Geo:
    available: bool
    country: Optional[str] = None
    city: Optional[str] = None
    lat: Optional[float] = None
    lon: Optional[float] = None
    source: Optional[str] = None
    reason: Optional[str] = None


@lru_cache(maxsize=1)
def _reader():
    if not config.GEOIP_DB_PATH:
        return None
    try:
        import maxminddb
        return maxminddb.open_database(config.GEOIP_DB_PATH)
    except Exception:
        return None


def provider_status() -> dict:
    if _reader() is not None:
        return {"configured": True, "provider": "MaxMind GeoLite2 (local database)",
                "message": "IP geolocation is active. Accuracy is approximate; VPNs, proxies and mobile "
                           "carriers can place users far from their real location."}
    return {"configured": False, "provider": None,
            "message": "No geolocation database is configured. Set GEOIP_DB_PATH to a GeoLite2-City .mmdb "
                       "file to enable location analysis for real logins. Demo events carry synthetic "
                       "locations and are labelled as such."}


def lookup(ip: str) -> Geo:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return Geo(False, reason="invalid address")
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
        return Geo(False, reason="private or reserved address")
    reader = _reader()
    if reader is None:
        return Geo(False, reason="geolocation not configured")
    try:
        rec = reader.get(ip) or {}
        loc = rec.get("location") or {}
        country = (rec.get("country") or {}).get("names", {}).get("en")
        city = (rec.get("city") or {}).get("names", {}).get("en")
        if country is None or loc.get("latitude") is None:
            return Geo(False, reason="no record for address")
        return Geo(True, country, city, float(loc["latitude"]), float(loc["longitude"]), "geoip-db")
    except Exception:
        return Geo(False, reason="lookup failed")
