"""Bounty program model — a company's disclosure program that reports are submitted against."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import List

from ..core.base import TimestampMixin, UUIDMixin


@dataclass
class Program(UUIDMixin, TimestampMixin):
    company_id: str = ""
    name: str = ""
    description: str = ""
    scope: List[str] = field(default_factory=list)  # in-scope assets, e.g. ["*.example.com"]
    is_active: bool = True

    def public_dict(self) -> dict:
        return {
            "id": self.id,
            "company_id": self.company_id,
            "name": self.name,
            "description": self.description,
            "scope": self.scope,
            "is_active": self.is_active,
            "created_at": self.created_at,
        }

    def scope_json(self) -> str:
        return json.dumps(self.scope)

    @staticmethod
    def scope_from_json(raw: str) -> List[str]:
        try:
            return json.loads(raw)
        except (TypeError, ValueError):
            return []
