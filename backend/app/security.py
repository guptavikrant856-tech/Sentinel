"""Password hashing, signed sessions, CSRF, rate limiting, auth dependencies."""
import hashlib
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy.orm import Session

from .config import config
from .db import get_db
from .models import User

SESSION_COOKIE = "sentinel_session"
DEVICE_COOKIE = "sentinel_device"

_hasher = PasswordHasher()  # argon2id with library defaults
_DUMMY_HASH = _hasher.hash("not-a-real-password-for-timing-equalisation")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: Optional[str]) -> bool:
    """Constant-ish time: unknown accounts are verified against a dummy hash."""
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_problems(password: str) -> list[str]:
    problems = []
    if len(password) < 10:
        problems.append("Use at least 10 characters.")
    if len(password) > 128:
        problems.append("Use at most 128 characters.")
    if password.isdigit() or password.isalpha():
        problems.append("Mix letters with numbers or symbols.")
    if password.lower() in {"password123", "1234567890", "qwertyuiop", "password12"}:
        problems.append("That password is too common.")
    return problems


def hash_device_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_device_token() -> str:
    return secrets.token_urlsafe(32)


# ---------- signed session ----------
_serializer = URLSafeTimedSerializer(config.SECRET_KEY, salt="sentinelai-session")


def make_session(user: User, restricted: bool = False) -> tuple[str, str]:
    csrf = secrets.token_urlsafe(24)
    token = _serializer.dumps({"uid": user.id, "v": user.token_version, "csrf": csrf, "r": restricted})
    return token, csrf


def read_session(token: Optional[str]) -> Optional[dict]:
    if not token:
        return None
    try:
        return _serializer.loads(token, max_age=config.SESSION_MAX_AGE)
    except BadSignature:
        return None


def set_session_cookie(response, token: str) -> None:
    response.set_cookie(SESSION_COOKIE, token, max_age=config.SESSION_MAX_AGE, httponly=True,
                        secure=config.COOKIE_SECURE, samesite="lax", path="/")


def set_device_cookie(response, token: str, persistent: bool) -> None:
    response.set_cookie(DEVICE_COOKIE, token, max_age=400 * 86400 if persistent else None, httponly=True,
                        secure=config.COOKIE_SECURE, samesite="lax", path="/")


# ---------- rate limiting (sliding window, in-memory, per process) ----------
class RateLimiter:
    def __init__(self):
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window: int) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()


def client_ip(request: Request) -> str:
    if config.TRUST_PROXY_HEADERS:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()[:45]
    return (request.client.host if request.client else "0.0.0.0")[:45]


# ---------- dependencies ----------
class AuthContext:
    def __init__(self, user: User, csrf: str, restricted: bool):
        self.user, self.csrf, self.restricted = user, csrf, restricted


def _context(request: Request, db: Session) -> Optional[AuthContext]:
    data = read_session(request.cookies.get(SESSION_COOKIE))
    if not data:
        return None
    user = db.get(User, data.get("uid"))
    if not user or user.token_version != data.get("v") or user.is_demo:
        return None
    return AuthContext(user, data.get("csrf", ""), bool(data.get("r")))


def require_user(request: Request, db: Session = Depends(get_db)) -> AuthContext:
    ctx = _context(request, db)
    if not ctx:
        raise HTTPException(401, "Not authenticated.")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        sent = request.headers.get("x-csrf-token", "")
        if not sent or not secrets.compare_digest(sent, ctx.csrf):
            raise HTTPException(403, "Missing or invalid CSRF token.")
    return ctx


def require_admin(ctx: AuthContext = Depends(require_user)) -> AuthContext:
    if ctx.user.role != "admin":
        raise HTTPException(403, "Administrator access required.")
    return ctx


def require_unrestricted_admin(ctx: AuthContext = Depends(require_admin)) -> AuthContext:
    if ctx.restricted:
        raise HTTPException(
            403,
            "This session is restricted because the sign-in was rated high risk. "
            "Configuration changes are blocked; sign in again from a recognised device.")
    return ctx


_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-']{1,64}@[A-Za-z0-9.\-]{1,185}\.[A-Za-z]{2,}$")


def valid_email(email: str) -> bool:
    return bool(_EMAIL_RE.match(email or "")) and len(email) <= 254
