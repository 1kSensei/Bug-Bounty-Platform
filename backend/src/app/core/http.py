"""Minimal HTTP primitives: Request, Response, and a path-pattern Router.

Stands in for FastAPI's routing + dependency injection. Route handlers
in user/routes.py, program/routes.py, and report/routes.py are plain
functions `(Request, deps) -> Response` — no decorator magic, no
framework types — so `server.py` (the stdlib http.server adapter) is
the *only* file that knows anything about actual HTTP. Porting this
onto real FastAPI later means deleting server.py and Router, and
turning each handler into an `@router.post(...)` — the handler bodies
themselves don't change.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass
class Request:
    method: str
    path: str
    headers: Dict[str, str]  # lowercased keys
    json: Dict[str, Any]
    path_params: Dict[str, str] = field(default_factory=dict)
    query: Dict[str, str] = field(default_factory=dict)
    user: Optional[Any] = None  # populated by an auth dependency, if required


@dataclass
class Response:
    status: int
    body: Any
    headers: Dict[str, str] = field(default_factory=dict)


Handler = Callable[[Request], Response]

_PARAM_RE = re.compile(r"\{(\w+)\}")


def _compile_pattern(path: str) -> re.Pattern:
    pattern = _PARAM_RE.sub(lambda m: f"(?P<{m.group(1)}>[^/]+)", path)
    return re.compile(f"^{pattern}$")


class Router:
    def __init__(self) -> None:
        self._routes: List[Tuple[str, re.Pattern, Handler]] = []

    def add(self, method: str, path: str, handler: Handler) -> None:
        self._routes.append((method.upper(), _compile_pattern(path), handler))

    def get(self, path: str, handler: Handler) -> None:
        self.add("GET", path, handler)

    def post(self, path: str, handler: Handler) -> None:
        self.add("POST", path, handler)

    def patch(self, path: str, handler: Handler) -> None:
        self.add("PATCH", path, handler)

    def include(self, other: "Router") -> None:
        self._routes.extend(other._routes)

    def match(self, method: str, path: str) -> Optional[Tuple[Handler, Dict[str, str]]]:
        for route_method, pattern, handler in self._routes:
            if route_method != method.upper():
                continue
            m = pattern.match(path)
            if m:
                return handler, m.groupdict()
        return None
