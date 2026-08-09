"""Report routes: submission (researchers), status transitions (companies
who own the program, or admins), and lifecycle-aware access control.

CVSS scoring happens server-side from the submitted vector string —
the client sends metric choices, never a raw score, so a researcher
can't self-report an inflated severity.
"""
from __future__ import annotations

from ..config import Settings
from ..core.database import Database
from ..core.dependencies import get_current_user
from ..core.http import Request, Response, Router
from ..cvss import CVSSError, score_vector
from ..errors import AuthorizationError, NotFoundError, ValidationError
from ..program.repository import ProgramRepository
from ..user.models import UserRole
from .models import Report, can_transition
from .repository import ReportRepository


def build_router(db: Database, settings: Settings) -> Router:
    router = Router()
    reports = ReportRepository(db)
    programs = ProgramRepository(db)

    def _can_view(user, report: Report) -> bool:
        if user.role == UserRole.ADMIN.value:
            return True
        if report.researcher_id == user.id:
            return True
        program = programs.get_by_id(report.program_id)
        return program is not None and program.company_id == user.id

    def _can_triage(user, report: Report) -> bool:
        if user.role == UserRole.ADMIN.value:
            return True
        program = programs.get_by_id(report.program_id)
        return program is not None and program.company_id == user.id

    def submit_report(request: Request) -> Response:
        user = get_current_user(request, db, settings)

        program_id = str(request.json.get("program_id", "")).strip()
        title = str(request.json.get("title", "")).strip()
        description = str(request.json.get("description", "")).strip()
        cvss_vector = request.json.get("cvss_vector")

        if not program_id:
            raise ValidationError("program_id is required")
        if not title:
            raise ValidationError("title is required")
        if len(description) < 20:
            raise ValidationError("description must be at least 20 characters")

        program = programs.get_by_id(program_id)
        if program is None or not program.is_active:
            raise ValidationError("program does not exist or is not accepting reports")

        cvss_score = cvss_severity = None
        if cvss_vector:
            try:
                result = score_vector(str(cvss_vector))
            except CVSSError as exc:
                raise ValidationError(f"invalid CVSS vector: {exc}") from exc
            cvss_score, cvss_severity = result.base_score, result.severity

        report = Report(
            program_id=program_id, researcher_id=user.id, title=title, description=description,
            cvss_vector=cvss_vector, cvss_score=cvss_score, cvss_severity=cvss_severity,
        )
        reports.create(report)
        return Response(201, report.public_dict())

    def get_report(request: Request) -> Response:
        user = get_current_user(request, db, settings)
        report = reports.get_by_id(request.path_params["id"])
        if report is None:
            raise NotFoundError("report not found")
        if not _can_view(user, report):
            raise AuthorizationError("you do not have access to this report")
        return Response(200, report.public_dict())

    def update_report_status(request: Request) -> Response:
        user = get_current_user(request, db, settings)
        report = reports.get_by_id(request.path_params["id"])
        if report is None:
            raise NotFoundError("report not found")
        if not _can_triage(user, report):
            raise AuthorizationError("only the owning company or an admin can triage this report")

        new_status = str(request.json.get("status", "")).strip()
        if not can_transition(report.status, new_status):
            raise ValidationError(
                f"cannot transition from '{report.status}' to '{new_status}'"
            )

        reports.update_status(report.id, new_status)
        updated = reports.get_by_id(report.id)
        return Response(200, updated.public_dict())

    def list_my_reports(request: Request) -> Response:
        user = get_current_user(request, db, settings)
        if user.role == UserRole.ADMIN.value:
            items = reports.list_all()
        elif user.role == UserRole.COMPANY.value:
            items = [
                r for program in programs.list_by_company(user.id)
                for r in reports.list_by_program(program.id)
            ]
        else:
            items = reports.list_by_researcher(user.id)
        return Response(200, {"reports": [r.public_dict() for r in items]})

    router.post("/api/reports", submit_report)
    router.get("/api/reports/{id}", get_report)
    router.patch("/api/reports/{id}", update_report_status)
    router.get("/api/reports", list_my_reports)
    return router
