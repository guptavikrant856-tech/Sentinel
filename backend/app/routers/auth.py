import logging

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import config
from ..db import get_db
from ..models import User
from ..security import (DEVICE_COOKIE, SESSION_COOKIE, AuthContext, client_ip, hash_password, limiter, make_session,
                        password_problems, require_user, set_device_cookie, set_session_cookie, valid_email, verify_password)
from ..services.audit import audit
from ..services.pipeline import process_login
from ..util import safe_identifier

router = APIRouter(prefix="/api/auth", tags=["auth"])
log = logging.getLogger("sentinelai.auth")


class RegisterIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    email: str = Field(max_length=254)
    password: str = Field(max_length=200)
    confirm_password: str = Field(max_length=200)


class LoginIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=200)
    remember_device: bool = False


def user_out(u: User) -> dict:
    return {"id": u.id, "name": u.name, "email": u.email, "role": u.role}


@router.post("/register", status_code=201)
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not limiter.allow(f"reg:{ip}", 10, 3600):
        raise HTTPException(429, "Too many registration attempts. Try again later.")
    email = body.email.strip().lower()
    errors: dict[str, str] = {}
    if not body.name.strip():
        errors["name"] = "Enter your name."
    if not valid_email(email):
        errors["email"] = "Enter a valid email address."
    problems = password_problems(body.password)
    if problems:
        errors["password"] = " ".join(problems)
    if body.password != body.confirm_password:
        errors["confirm_password"] = "Passwords do not match."
    if errors:
        raise HTTPException(422, {"message": "Check the highlighted fields.", "fields": errors})
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, {"message": "An account with this email already exists.", "fields": {"email": "Already registered."}})
    has_admin = db.scalar(select(func.count()).select_from(User).where(User.role == "admin", User.is_demo.is_(False)))
    user = User(name=body.name.strip(), email=email, password_hash=hash_password(body.password),
                role="user" if has_admin else "admin")
    db.add(user)
    audit(db, user, "user.register", email, {"role": user.role})
    db.commit()
    return {"user": user_out(user), "message": "Account created. You can sign in now."}


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    ident = safe_identifier(body.email)
    # Throttling, not lockout: blocked requests are told to wait, and the real user can sign in later.
    if not limiter.allow(f"login-ip:{ip}", config.RATE_PER_IP, config.RATE_WINDOW) or \
            not limiter.allow(f"login-acct:{ip}:{ident}", config.RATE_PER_ACCOUNT_IP, config.RATE_WINDOW):
        raise HTTPException(429, "Too many sign-in attempts. Wait a few minutes and try again.",
                            headers={"Retry-After": str(config.RATE_WINDOW)})
    user = db.scalar(select(User).where(User.email == body.email.strip().lower(), User.is_demo.is_(False)))
    ok = verify_password(body.password, user.password_hash if user else None)
    result = process_login(db, user=user, identifier=ident, ip=ip,
                           user_agent=request.headers.get("user-agent"), success=ok,
                           device_token=request.cookies.get(DEVICE_COOKIE) if user else None)
    if not ok:
        raise HTTPException(401, "Invalid email or password.")
    risk = result["risk"]
    restricted = risk["level"] == "high"
    token, csrf = make_session(user, restricted)
    set_session_cookie(response, token)
    if result["device_token"]:
        set_device_cookie(response, result["device_token"], body.remember_device)
    return {"user": user_out(user), "csrf_token": csrf, "restricted": restricted,
            "risk": {"score": risk["score"], "level": risk["level"]}}


@router.post("/logout")
def logout(response: Response, ctx: AuthContext = Depends(require_user)):
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(ctx: AuthContext = Depends(require_user)):
    return {"user": user_out(ctx.user), "csrf_token": ctx.csrf, "restricted": ctx.restricted}


class ProfileIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)


@router.patch("/profile")
def update_profile(body: ProfileIn, ctx: AuthContext = Depends(require_user), db: Session = Depends(get_db)):
    ctx.user.name = body.name.strip()
    audit(db, ctx.user, "profile.update", ctx.user.email)
    db.commit()
    return {"user": user_out(ctx.user)}


class PasswordIn(BaseModel):
    current_password: str = Field(max_length=200)
    new_password: str = Field(max_length=200)


@router.post("/password")
def change_password(body: PasswordIn, response: Response, ctx: AuthContext = Depends(require_user),
                    db: Session = Depends(get_db)):
    if not verify_password(body.current_password, ctx.user.password_hash):
        raise HTTPException(403, "Current password is incorrect.")
    problems = password_problems(body.new_password)
    if problems:
        raise HTTPException(422, " ".join(problems))
    ctx.user.password_hash = hash_password(body.new_password)
    ctx.user.token_version += 1  # invalidates every other session
    audit(db, ctx.user, "password.change", ctx.user.email)
    db.commit()
    token, csrf = make_session(ctx.user, ctx.restricted)
    set_session_cookie(response, token)
    return {"ok": True, "csrf_token": csrf}
