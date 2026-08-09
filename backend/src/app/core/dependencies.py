"""Auth "dependencies" — request -> authenticated User, and role checks.

Named after FastAPI's `Depends()` pattern even though there's no
FastAPI here: `get_current_user` and `require_role` are the same
functions a real `Depends(get_current_user)` / `Depends(require_role(...))`
would wrap, just called directly from each route handler instead of
injected by a framework. This keeps auth logic in exactly one place
(here) rather than duplicated across every handler that needs it.
"""
from __future__ import annotations

from typing import Callable, Iterable

from ..config import Settings
from ..core.database import Database
from ..core.http import Request
from ..core.security import TokenError, decode_jwt
from ..errors import AuthenticationError, AuthorizationError
from ..user.models import User
from ..user.repository import UserRepository


def get_current_user(request: Request, db: Database, settings: Settings) -> User:
    auth_header = request.headers.get("authorization", "")
    if not auth_header.lower().startswith("bearer "):
        raise AuthenticationError("missing or malformed Authorization header")

    token = auth_header[7:].strip()
    try:
        payload = decode_jwt(token, settings.secret_key)
    except TokenError as exc:
        raise AuthenticationError(str(exc)) from exc

    if payload.get("type") != "access":
        raise AuthenticationError("not an access token")

    repo = UserRepository(db)
    user = repo.get_by_id(payload["sub"])
    if user is None:
        raise AuthenticationError("user no longer exists")

    # A password change / explicit logout bumps token_version, which
    # instantly invalidates every access/refresh token issued before
    # that point -- no server-side token blocklist to maintain.
    if payload.get("tv") != user.token_version:
        raise AuthenticationError("token has been revoked")

    return user


def require_role(*allowed_roles: str) -> Callable[[User], None]:
    """Build a check that raises unless the user's role is in `allowed_roles`.

    Usage inside a handler:  require_role("admin", "company")(request.user)
    """

    def check(user: User) -> None:
        if user.role not in allowed_roles:
            raise AuthorizationError(
                f"role '{user.role}' is not permitted; requires one of {sorted(allowed_roles)}"
            )

    return check
