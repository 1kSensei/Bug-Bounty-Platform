"""Program repository — data access for `programs`."""
from __future__ import annotations

from typing import List, Optional

from ..core.base import now_iso
from ..core.database import Database
from .models import Program


class ProgramRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, program: Program) -> Program:
        with self.db.session() as conn:
            conn.execute(
                """INSERT INTO programs
                   (id, company_id, name, description, scope, is_active, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    program.id, program.company_id, program.name, program.description,
                    program.scope_json(), int(program.is_active),
                    program.created_at, program.updated_at,
                ),
            )
        return program

    def _row_to_program(self, row) -> Program:
        return Program(
            id=row["id"], company_id=row["company_id"], name=row["name"],
            description=row["description"], scope=Program.scope_from_json(row["scope"]),
            is_active=bool(row["is_active"]),
            created_at=row["created_at"], updated_at=row["updated_at"],
        )

    def get_by_id(self, program_id: str) -> Optional[Program]:
        with self.db.session() as conn:
            row = conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
        return self._row_to_program(row) if row else None

    def list_active(self) -> List[Program]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT * FROM programs WHERE is_active = 1 ORDER BY created_at DESC"
            ).fetchall()
        return [self._row_to_program(r) for r in rows]

    def list_by_company(self, company_id: str) -> List[Program]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT * FROM programs WHERE company_id = ? ORDER BY created_at DESC", (company_id,)
            ).fetchall()
        return [self._row_to_program(r) for r in rows]
