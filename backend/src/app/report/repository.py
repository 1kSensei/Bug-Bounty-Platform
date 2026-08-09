"""Report repository — data access for `reports`."""
from __future__ import annotations

from typing import List, Optional

from ..core.base import now_iso
from ..core.database import Database
from .models import Report


class ReportRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, report: Report) -> Report:
        with self.db.session() as conn:
            conn.execute(
                """INSERT INTO reports
                   (id, program_id, researcher_id, title, description,
                    cvss_vector, cvss_score, cvss_severity, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    report.id, report.program_id, report.researcher_id, report.title,
                    report.description, report.cvss_vector, report.cvss_score,
                    report.cvss_severity, report.status, report.created_at, report.updated_at,
                ),
            )
        return report

    def _row_to_report(self, row) -> Report:
        return Report(
            id=row["id"], program_id=row["program_id"], researcher_id=row["researcher_id"],
            title=row["title"], description=row["description"],
            cvss_vector=row["cvss_vector"], cvss_score=row["cvss_score"],
            cvss_severity=row["cvss_severity"], status=row["status"],
            created_at=row["created_at"], updated_at=row["updated_at"],
        )

    def get_by_id(self, report_id: str) -> Optional[Report]:
        with self.db.session() as conn:
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        return self._row_to_report(row) if row else None

    def update_status(self, report_id: str, status: str) -> None:
        with self.db.session() as conn:
            conn.execute(
                "UPDATE reports SET status = ?, updated_at = ? WHERE id = ?",
                (status, now_iso(), report_id),
            )

    def list_by_researcher(self, researcher_id: str) -> List[Report]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT * FROM reports WHERE researcher_id = ? ORDER BY created_at DESC",
                (researcher_id,),
            ).fetchall()
        return [self._row_to_report(r) for r in rows]

    def list_by_program(self, program_id: str) -> List[Report]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT * FROM reports WHERE program_id = ? ORDER BY created_at DESC",
                (program_id,),
            ).fetchall()
        return [self._row_to_report(r) for r in rows]

    def list_all(self) -> List[Report]:
        with self.db.session() as conn:
            rows = conn.execute("SELECT * FROM reports ORDER BY created_at DESC").fetchall()
        return [self._row_to_report(r) for r in rows]
