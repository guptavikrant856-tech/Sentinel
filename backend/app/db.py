from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import config

_is_sqlite = config.DATABASE_URL.startswith("sqlite")
engine = create_engine(
    config.DATABASE_URL,
    connect_args={"check_same_thread": False} if _is_sqlite else {},
    pool_pre_ping=True,
    **({} if _is_sqlite else {"pool_size": 1, "max_overflow": 2, "pool_recycle": 300}),
)

if _is_sqlite:
    @event.listens_for(engine, "connect")
    def _fk_pragma(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


_ready = False


def init_db() -> None:
    global _ready
    from . import models  # noqa: F401  (register tables)
    Base.metadata.create_all(engine)
    _ready = True


def ensure_ready() -> None:
    """Idempotent; lets serverless hosts (where lifespan events may not run) create tables on the first request."""
    if not _ready:
        init_db()
