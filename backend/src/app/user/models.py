"""User model and role enum."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ..core.base import TimestampMixin, UUIDMixin


class UserRole(str, Enum):
    USER = "user"        # researcher submitting reports
    COMPANY = "company"   # runs bounty programs, triages reports
    ADMIN = "admin"        # platform oversight


@dataclass
class User(UUIDMixin, TimestampMixin):
    email: str = ""
    username: str = ""
    password_hash: str = ""
    role: str = UserRole.USER.value
    token_version: int = 0

    def public_dict(self) -> dict:
        """Fields safe to return over the API — never password_hash."""
        return {
            "id": self.id,
            "email": self.email,
            "username": self.username,
            "role": self.role,
            "created_at": self.created_at,
        }
