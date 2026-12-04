from conftest import PASSWORD, login, register
from app.models import LoginEvent, User
from app.security import hash_password, verify_password
from sqlalchemy import select


def test_password_hashing_is_argon2_and_verifies(db):
    h = hash_password(PASSWORD)
    assert h.startswith("$argon2") and PASSWORD not in h
    assert verify_password(PASSWORD, h) and not verify_password("wrong", h)
    assert not verify_password(PASSWORD, None)


def test_register_stores_only_hash_and_first_user_is_admin(client, db):
    assert register(client).status_code == 201
    assert register(client, email="user@corp.test").status_code == 201
    users = {u.email: u for u in db.scalars(select(User))}
    assert users["admin@corp.test"].role == "admin" and users["user@corp.test"].role == "user"
    assert all(PASSWORD not in u.password_hash for u in users.values())


def test_register_validation_is_server_side(client):
    r = client.post("/api/auth/register", json={"name": "x", "email": "nope", "password": "short", "confirm_password": "other"})
    assert r.status_code == 422
    assert set(r.json()["fields"]) >= {"email", "password", "confirm_password"}


def test_successful_login_records_event_and_sets_cookies(client, db):
    register(client)
    r = login(client)
    assert r.status_code == 200 and r.json()["user"]["role"] == "admin"
    assert "sentinel_session" in client.cookies
    ev = db.scalars(select(LoginEvent)).all()
    assert len(ev) == 1 and ev[0].success and ev[0].risk_level == "low" and not ev[0].is_demo


def test_failed_login_is_generic_and_recorded(client, db):
    register(client)
    wrong = login(client, password="not-the-password")
    unknown = login(client, email="ghost@corp.test")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["detail"] == unknown.json()["detail"] == "Invalid email or password."
    assert db.scalars(select(LoginEvent).where(LoginEvent.success.is_(False))).all().__len__() == 2


def test_password_typed_into_email_field_is_never_stored(client, db):
    login(client, email="my secret password 123")
    assert db.scalars(select(LoginEvent)).first().account_identifier == "[invalid-identifier]"


def test_login_is_rate_limited_not_locked_out(client):
    register(client)
    codes = [login(client, password="bad").status_code for _ in range(14)]
    assert 429 in codes
    # a different source still gets through; the account itself is not locked
    assert login(client, ip="198.51.100.99").status_code == 200


def test_csrf_required_for_state_changes(client):
    register(client)
    login(client)
    del client.headers["X-CSRF-Token"]
    assert client.post("/api/auth/logout").status_code == 403
