"""Environment-based configuration. No secrets are hard-coded."""
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _bool(name: str, default: bool = False) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


ON_VERCEL = bool(os.getenv("VERCEL"))


def _load_secret_key() -> str:
    env = os.getenv("SECRET_KEY")
    if env:
        return env
    if ON_VERCEL:
        raise RuntimeError("SECRET_KEY must be set as an environment variable on Vercel.")
    # Development fallback: generate once and keep in a git-ignored file.
    path = BASE_DIR / ".secret_key"
    if path.exists():
        return path.read_text().strip()
    key = secrets.token_urlsafe(48)
    try:
        path.write_text(key)
        path.chmod(0o600)
    except OSError:
        pass
    return key


class Config:
    DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:////tmp/sentinelai.db" if ON_VERCEL else f"sqlite:///{BASE_DIR / 'sentinelai.db'}")
    SECRET_KEY = _load_secret_key()
    COOKIE_SECURE = _bool("COOKIE_SECURE", False)  # set true behind HTTPS
    SESSION_MAX_AGE = _int("SESSION_MAX_AGE_SECONDS", 12 * 3600)
    TRUST_PROXY_HEADERS = _bool("TRUST_PROXY_HEADERS", False)  # honour X-Forwarded-For
    MODEL_DIR = Path(os.getenv("MODEL_DIR", "/tmp/models" if ON_VERCEL else str(BASE_DIR / "models")))
    ON_VERCEL = ON_VERCEL
    # Fit a synthetic-data model in memory when none exists (serverless instances start with an empty disk).
    AUTO_TRAIN = _bool("AUTO_TRAIN", ON_VERCEL)
    GEOIP_DB_PATH = os.getenv("GEOIP_DB_PATH", "")  # path to a MaxMind GeoLite2-City .mmdb
    # SMTP (optional)
    SMTP_HOST = os.getenv("SMTP_HOST", "")
    SMTP_PORT = _int("SMTP_PORT", 587)
    SMTP_USER = os.getenv("SMTP_USER", "")
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
    SMTP_FROM = os.getenv("SMTP_FROM", "sentinelai@localhost")
    SMTP_STARTTLS = _bool("SMTP_STARTTLS", True)
    # Rate limiting for the login endpoint (sliding window, seconds)
    RATE_WINDOW = _int("RATE_LIMIT_WINDOW_SECONDS", 300)
    RATE_PER_IP = _int("RATE_LIMIT_PER_IP", 40)
    RATE_PER_ACCOUNT_IP = _int("RATE_LIMIT_PER_ACCOUNT_IP", 12)
    FRONTEND_DIST = Path(os.getenv("FRONTEND_DIST", str(BASE_DIR.parent / "frontend" / "dist")))


config = Config()
