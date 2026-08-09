"""Program routes: companies create and manage bounty programs; anyone
authenticated can list active ones to decide what to submit a report against.
"""
from __future__ import annotations

from ..config import Settings
from ..core.database import Database
from ..core.dependencies import get_current_user, require_role
from ..core.http import Request, Response, Router
from ..errors import NotFoundError, ValidationError
from ..user.models import UserRole
from .models import Program
from .repository import ProgramRepository


def build_router(db: Database, settings: Settings) -> Router:
    router = Router()
    repo = ProgramRepository(db)

    def create_program(request: Request) -> Response:
        user = get_current_user(request, db, settings)
        require_role(UserRole.COMPANY.value, UserRole.ADMIN.value)(user)

        name = str(request.json.get("name", "")).strip()
        if not name:
            raise ValidationError("name is required")
        description = str(request.json.get("description", ""))
        scope = request.json.get("scope", [])
        if not isinstance(scope, list):
            raise ValidationError("scope must be a list of strings")

        program = Program(company_id=user.id, name=name, description=description, scope=scope)
        repo.create(program)
        return Response(201, program.public_dict())

    def list_programs(request: Request) -> Response:
        get_current_user(request, db, settings)  # any authenticated role
        return Response(200, {"programs": [p.public_dict() for p in repo.list_active()]})

    def get_program(request: Request) -> Response:
        get_current_user(request, db, settings)
        program = repo.get_by_id(request.path_params["id"])
        if program is None:
            raise NotFoundError("program not found")
        return Response(200, program.public_dict())

    router.post("/api/programs", create_program)
    router.get("/api/programs", list_programs)
    router.get("/api/programs/{id}", get_program)
    return router
