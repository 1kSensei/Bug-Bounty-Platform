"""Request validation for the user module.

Stands in for Pydantic's `BaseModel` request/response schemas: plain
functions that take the raw parsed-JSON dict and either return a
cleaned dict or raise `ValidationError` with a message naming the
field, same contract a Pydantic `ValidationError` would give the
client, just without the library.
"""
from __future__ import annotations

import re
from typing import Any, Dict

from ..errors import ValidationError
from .models import UserRole

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_-]{3,32}$")


def validate_register(data: Dict[str, Any]) -> Dict[str, Any]:
    email = str(data.get("email", "")).strip().lower()
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    role = str(data.get("role", UserRole.USER.value))

    if not _EMAIL_RE.match(email):
        raise ValidationError("invalid email address")
    if not _USERNAME_RE.match(username):
        raise ValidationError("username must be 3-32 characters: letters, digits, - or _")
    if len(password) < 8:
        raise ValidationError("password must be at least 8 characters")
    if role not in (r.value for r in UserRole):
        raise ValidationError(f"role must be one of {[r.value for r in UserRole]}")

    return {"email": email, "username": username, "password": password, "role": role}


def validate_login(data: Dict[str, Any]) -> Dict[str, Any]:
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    if not email or not password:
        raise ValidationError("email and password are required")
    return {"email": email, "password": password}


def validate_refresh(data: Dict[str, Any]) -> Dict[str, Any]:
    token = str(data.get("refresh_token", "")).strip()
    if not token:
        raise ValidationError("refresh_token is required")
    return {"refresh_token": token}
