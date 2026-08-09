"""Shared application exceptions.

Every route handler raises one of these instead of returning ad-hoc
error shapes; the server layer (server.py) catches this hierarchy in
one place and turns it into the right HTTP status + JSON body, so
individual handlers never touch HTTP status codes directly.
"""
from __future__ import annotations


class AppError(Exception):
    status_code = 500

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ValidationError(AppError):
    status_code = 422


class NotFoundError(AppError):
    status_code = 404


class ConflictError(AppError):
    status_code = 409


class AuthenticationError(AppError):
    status_code = 401


class AuthorizationError(AppError):
    status_code = 403
