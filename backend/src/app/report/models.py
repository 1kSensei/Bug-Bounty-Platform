"""Vulnerability report model and its lifecycle state machine.

Status flow: submitted -> triaged -> accepted -> resolved
                  \\-> rejected     \\-> rejected

`ALLOWED_TRANSITIONS` is the single source of truth for which status
changes are legal; `report/routes.py` checks against it before writing
anything, so an invalid transition (e.g. `resolved` -> `triaged`) is
rejected before it ever reaches the database.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Dict, Optional, Set

from ..core.base import TimestampMixin, UUIDMixin


class ReportStatus(str, Enum):
    SUBMITTED = "submitted"
    TRIAGED = "triaged"
    ACCEPTED = "accepted"
    RESOLVED = "resolved"
    REJECTED = "rejected"


ALLOWED_TRANSITIONS: Dict[str, Set[str]] = {
    ReportStatus.SUBMITTED.value: {ReportStatus.TRIAGED.value, ReportStatus.REJECTED.value},
    ReportStatus.TRIAGED.value: {ReportStatus.ACCEPTED.value, ReportStatus.REJECTED.value},
    ReportStatus.ACCEPTED.value: {ReportStatus.RESOLVED.value, ReportStatus.REJECTED.value},
    ReportStatus.RESOLVED.value: set(),   # terminal
    ReportStatus.REJECTED.value: set(),   # terminal
}


def can_transition(current: str, target: str) -> bool:
    return target in ALLOWED_TRANSITIONS.get(current, set())


@dataclass
class Report(UUIDMixin, TimestampMixin):
    program_id: str = ""
    researcher_id: str = ""
    title: str = ""
    description: str = ""
    cvss_vector: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None
    status: str = ReportStatus.SUBMITTED.value

    def public_dict(self) -> dict:
        return {
            "id": self.id,
            "program_id": self.program_id,
            "researcher_id": self.researcher_id,
            "title": self.title,
            "description": self.description,
            "cvss_vector": self.cvss_vector,
            "cvss_score": self.cvss_score,
            "cvss_severity": self.cvss_severity,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
