"""Application settings — a plain dataclass in place of Pydantic Settings.

`from_env()` reads the same variable names the original spec's
`.env.example` documents (SECRET_KEY, JWT_ALGORITHM, token lifetimes,
CORS_ORIGINS), so a real `.env` file drops in unchanged if this is
later ported back onto Pydantic Settings.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import List


def _split_origins(raw: str) -> List[str]:
    raw = raw.strip()
    if raw.startswith("["):
        # tolerate the JSON-array-looking form from .env.example without needing json.loads + quotes
        raw = raw.strip("[]").replace('"', "").replace("'", "")
    return [o.strip() for o in raw.split(",") if o.strip()]


@dataclass
class Settings:
    database_path: str = ":memory:"
    secret_key: str = "dev-secret-change-me"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    cors_origins: List[str] = field(default_factory=lambda: ["http://localhost:3000"])

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_path=os.environ.get("DATABASE_PATH", ":memory:"),
            secret_key=os.environ.get("SECRET_KEY", "dev-secret-change-me"),
            jwt_algorithm=os.environ.get("JWT_ALGORITHM", "HS256"),
            access_token_expire_minutes=int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", "15")),
            refresh_token_expire_days=int(os.environ.get("REFRESH_TOKEN_EXPIRE_DAYS", "7")),
            cors_origins=_split_origins(os.environ.get("CORS_ORIGINS", "http://localhost:3000")),
        )
