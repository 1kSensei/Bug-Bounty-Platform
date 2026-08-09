"""User routes: registration, login, token refresh, current-user profile.

`build_router(db, settings)` closes over its dependencies and returns
a `Router` — the same shape `program/routes.py` and `report/routes.py`
use, so `server.py` just calls all three and merges them.
"""
from __future__ import annotations

from ..core.database import Database
from ..core.dependencies import get_current_user
from ..core.http import Request, Response, Router
from ..core.security import (
    create_access_token,
    create_refresh_token,
    decode_jwt,
    hash_password,
    verify_password,
    TokenError,
)
from ..config import Settings
from ..errors import AuthenticationError, ConflictError, ValidationError
from .models import User
from .repository import UserRepository
from .schemas import validate_login, validate_refresh, validate_register


def build_router(db: Database, settings: Settings) -> Router:
    router = Router()
    repo = UserRepository(db)

    def _tokens_for(user: User) -> dict:
        return {
            "access_token": create_access_token(
                user.id, user.role, user.token_version, settings.secret_key,
                settings.access_token_expire_minutes,
            ),
            "refresh_token": create_refresh_token(
                user.id, user.token_version, settings.secret_key,
                settings.refresh_token_expire_days,
            ),
            "token_type": "bearer",
        }

    def register(request: Request) -> Response:
        data = validate_register(request.json)

        if repo.get_by_email(data["email"]) is not None:
            raise ConflictError("an account with this email already exists")
        if repo.get_by_username(data["username"]) is not None:
            raise ConflictError("this username is taken")

        user = User(
            email=data["email"],
            username=data["username"],
            password_hash=hash_password(data["password"]),
            role=data["role"],
        )
        repo.create(user)
        return Response(201, {"user": user.public_dict(), **_tokens_for(user)})

    def login(request: Request) -> Response:
        data = validate_login(request.json)
        user = repo.get_by_email(data["email"])
        if user is None or not verify_password(data["password"], user.password_hash):
            raise AuthenticationError("invalid email or password")
        return Response(200, {"user": user.public_dict(), **_tokens_for(user)})

    def refresh(request: Request) -> Response:
        data = validate_refresh(request.json)
        try:
            payload = decode_jwt(data["refresh_token"], settings.secret_key)
        except TokenError as exc:
            raise AuthenticationError(str(exc)) from exc

        if payload.get("type") != "refresh":
            raise AuthenticationError("not a refresh token")

        user = repo.get_by_id(payload["sub"])
        if user is None or payload.get("tv") != user.token_version:
            raise AuthenticationError("refresh token has been revoked")

        return Response(200, _tokens_for(user))

    def me(request: Request) -> Response:
        user = get_current_user(request, db, settings)
        return Response(200, {"user": user.public_dict()})

    def logout_everywhere(request: Request) -> Response:
        """Invalidate every outstanding token for this user at once."""
        user = get_current_user(request, db, settings)
        repo.bump_token_version(user.id)
        return Response(200, {"message": "all sessions revoked"})

    router.post("/api/auth/register", register)
    router.post("/api/auth/login", login)
    router.post("/api/auth/refresh", refresh)
    router.get("/api/users/me", me)
    router.post("/api/auth/logout-everywhere", logout_everywhere)
    return router
