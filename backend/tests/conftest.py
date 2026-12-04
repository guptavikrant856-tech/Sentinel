import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="sentinel-test-")
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ["MODEL_DIR"] = f"{_tmp}/models"
os.environ["SECRET_KEY"] = "test-secret-key-not-for-production"
os.environ["TRUST_PROXY_HEADERS"] = "1"
os.environ.pop("SMTP_HOST", None)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.db import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.ml import isolation  # noqa: E402
from app.security import limiter  # noqa: E402
from app import models  # noqa: E402,F401

PASSWORD = "correct-horse-42"


@pytest.fixture(autouse=True)
def fresh_state():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    limiter.reset()
    isolation.reset_cache()
    p = isolation.model_path()
    if p.exists():
        p.unlink()
    yield


@pytest.fixture
def db():
    with SessionLocal() as s:
        yield s


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def register(client, email="admin@corp.test", name="Admin", password=PASSWORD):
    return client.post("/api/auth/register", json={"name": name, "email": email, "password": password,
                                                   "confirm_password": password})


def login(client, email="admin@corp.test", password=PASSWORD, ip="198.51.100.5", ua="Mozilla/5.0 (X11; Linux) Firefox/125.0"):
    r = client.post("/api/auth/login", json={"email": email, "password": password},
                    headers={"X-Forwarded-For": ip, "User-Agent": ua})
    if r.status_code == 200:
        client.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return r


@pytest.fixture
def admin(client):
    assert register(client).status_code == 201
    assert login(client).status_code == 200
    return client
