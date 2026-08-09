"""Database session management.

The original spec uses SQLAlchemy 2.0 (async) against PostgreSQL 18.
Neither asyncpg nor SQLAlchemy is installable here, so this uses
Python's stdlib `sqlite3` instead — synchronous, but wrapped behind
the same "get a connection, use it, it closes itself" shape a real
async session dependency would have, via a context manager. Swapping
this module for an `AsyncSession` factory later doesn't require
touching any repository's public interface, only its body.

`sqlite3.connect(..., check_same_thread=False)` plus one connection
per operation (rather than one long-lived global connection) avoids
the classic "SQLite database is locked" error under the demo server's
threaded request handling, at the cost of reconnecting per call —
fine at this scale, and how you'd want a *serverless* SQLite setup
(e.g. per-request Lambda) to behave anyway.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,
    email           TEXT UNIQUE NOT NULL,
    username        TEXT UNIQUE NOT NULL,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('user', 'company', 'admin')),
    token_version   INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS programs (
    id              TEXT PRIMARY KEY,
    company_id      TEXT NOT NULL REFERENCES users(id),
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    scope           TEXT NOT NULL DEFAULT '[]',
    is_active       INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id              TEXT PRIMARY KEY,
    program_id      TEXT NOT NULL REFERENCES programs(id),
    researcher_id   TEXT NOT NULL REFERENCES users(id),
    title           TEXT NOT NULL,
    description     TEXT NOT NULL,
    cvss_vector     TEXT,
    cvss_score      REAL,
    cvss_severity   TEXT,
    status          TEXT NOT NULL DEFAULT 'submitted'
                    CHECK (status IN ('submitted', 'triaged', 'accepted', 'resolved', 'rejected')),
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_programs_company ON programs(company_id);
CREATE INDEX IF NOT EXISTS idx_reports_program ON reports(program_id);
CREATE INDEX IF NOT EXISTS idx_reports_researcher ON reports(researcher_id);
"""


class Database:
    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self._shared_conn = None
        if path == ":memory:":
            # :memory: is per-connection; a real in-memory demo DB needs
            # one connection kept alive for the process lifetime, or
            # every new connection sees an empty database.
            self._shared_conn = sqlite3.connect(path, check_same_thread=False)
            self._shared_conn.row_factory = sqlite3.Row
            self._shared_conn.execute("PRAGMA foreign_keys = ON")
        self.init_schema()

    def _raw_connect(self) -> sqlite3.Connection:
        if self._shared_conn is not None:
            return self._shared_conn
        conn = sqlite3.connect(self.path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def init_schema(self) -> None:
        with self.session() as conn:
            conn.executescript(_SCHEMA)

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        """Yield a connection; commit on success, roll back on any exception."""
        conn = self._raw_connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            if self._shared_conn is None:
                conn.close()

    def close(self) -> None:
        if self._shared_conn is not None:
            self._shared_conn.close()
            self._shared_conn = None


def default_db_path() -> str:
    return str(Path(__file__).resolve().parents[3] / "bugbounty.db")
