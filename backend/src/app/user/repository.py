"""User repository — the only module that writes SQL for `users`.

Every other layer (routes, dependencies) talks to `User` objects, not
rows or SQL. This is the boundary the spec's "Repository pattern" note
refers to: swapping SQLite for the original's async PostgreSQL means
rewriting this one file, not anything that calls it.
"""
from __future__ import annotations

from typing import Optional

from ..core.base import now_iso
from ..core.database import Database
from .models import User


class UserRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, user: User) -> User:
        with self.db.session() as conn:
            conn.execute(
                """INSERT INTO users
                   (id, email, username, password_hash, role, token_version, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    user.id, user.email, user.username, user.password_hash,
                    user.role, user.token_version, user.created_at, user.updated_at,
                ),
            )
        return user

    def _row_to_user(self, row) -> User:
        return User(
            id=row["id"], email=row["email"], username=row["username"],
            password_hash=row["password_hash"], role=row["role"],
            token_version=row["token_version"],
            created_at=row["created_at"], updated_at=row["updated_at"],
        )

    def get_by_id(self, user_id: str) -> Optional[User]:
        with self.db.session() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._row_to_user(row) if row else None

    def get_by_email(self, email: str) -> Optional[User]:
        with self.db.session() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        return self._row_to_user(row) if row else None

    def get_by_username(self, username: str) -> Optional[User]:
        with self.db.session() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return self._row_to_user(row) if row else None

    def bump_token_version(self, user_id: str) -> None:
        """Invalidate every outstanding access/refresh token for this user."""
        with self.db.session() as conn:
            conn.execute(
                "UPDATE users SET token_version = token_version + 1, updated_at = ? WHERE id = ?",
                (now_iso(), user_id),
            )

    def list_all(self) -> list[User]:
        with self.db.session() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY created_at").fetchall()
        return [self._row_to_user(r) for r in rows]
