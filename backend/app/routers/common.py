from datetime import timedelta
from typing import Literal

from fastapi import Query

from ..util import utcnow

Mode = Literal["real", "demo"]
RANGES = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}


def is_demo(mode: str) -> bool:
    return mode == "demo"


def range_start(rng: str):
    return utcnow() - RANGES.get(rng, RANGES["24h"])


ModeQ = Query("real", pattern="^(real|demo)$")
RangeQ = Query("24h", alias="range", pattern="^(24h|7d|30d)$")
