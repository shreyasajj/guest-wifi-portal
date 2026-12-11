from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import event, inspect, text
from sqlmodel import Session, SQLModel, create_engine

from . import models  # registers the tables; access levels for the migration

_engine = None


def init_engine(url: str):
    global _engine
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    _engine = create_engine(url, connect_args=connect_args)
    if url.startswith("sqlite"):

        @event.listens_for(_engine, "connect")
        def _pragmas(dbapi_conn, _):  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.close()

    SQLModel.metadata.create_all(_engine)
    with _engine.begin() as conn:
        if "blocked" not in {column["name"] for column in inspect(conn).get_columns("device")}:
            conn.execute(text("ALTER TABLE device ADD COLUMN blocked BOOLEAN NOT NULL DEFAULT false"))
        audit_columns = {column["name"] for column in inspect(conn).get_columns("auditlog")}
        if "resolved_at" not in audit_columns:
            conn.execute(text("ALTER TABLE auditlog ADD COLUMN resolved_at DATETIME"))
        if "resolved_by" not in audit_columns:
            conn.execute(text("ALTER TABLE auditlog ADD COLUMN resolved_by VARCHAR"))
        # Approval requests for numbers that aren't in the contacts.
        approval_columns = {column["name"] for column in inspect(conn).get_columns("approval_requests")}
        if "kind" not in approval_columns:
            conn.execute(text("ALTER TABLE approval_requests ADD COLUMN kind VARCHAR NOT NULL DEFAULT 'birthday'"))
        for name in ("entered_phone", "entered_first_name", "entered_last_name"):
            if name not in approval_columns:
                conn.execute(text(f"ALTER TABLE approval_requests ADD COLUMN {name} VARCHAR"))
        # Computer/Tablet were folded into Other
        conn.execute(text("UPDATE device SET type = 'other' WHERE type NOT IN ('phone', 'other')"))
        # Person access levels: everyone who existed before starts at standard.
        if "access_level" not in {column["name"] for column in inspect(conn).get_columns("person")}:
            conn.execute(text("ALTER TABLE person ADD COLUMN access_level VARCHAR NOT NULL DEFAULT 'standard'"))
        levels = ", ".join(f"'{level.value}'" for level in models.AccessLevel)
        conn.execute(
            text(f"UPDATE person SET access_level = 'standard' WHERE access_level IS NULL OR access_level NOT IN ({levels})")
        )
    return _engine


def get_engine():
    if _engine is None:
        raise RuntimeError("database not initialised")
    return _engine


@contextmanager
def session_scope() -> Iterator[Session]:
    with Session(get_engine(), expire_on_commit=False) as session:
        yield session


def get_session() -> Iterator[Session]:
    """FastAPI dependency."""
    with Session(get_engine(), expire_on_commit=False) as session:
        yield session
