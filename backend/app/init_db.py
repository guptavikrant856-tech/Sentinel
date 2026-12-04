"""Schema initialisation.   python -m app.init_db          create tables
                           python -m app.init_db --sql    print PostgreSQL DDL
"""
import sys

from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateIndex, CreateTable

from . import models  # noqa: F401
from .db import Base, engine, init_db

if __name__ == "__main__":
    if "--sql" in sys.argv:
        for t in Base.metadata.sorted_tables:
            print(str(CreateTable(t).compile(dialect=postgresql.dialect())).strip() + ";")
            for ix in t.indexes:
                print(str(CreateIndex(ix).compile(dialect=postgresql.dialect())).strip() + ";")
    else:
        init_db()
        print(f"Tables ready on {engine.url.render_as_string(hide_password=True)}")
