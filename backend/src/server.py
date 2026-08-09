"""stdlib HTTP server — the ASGI+uvicorn stand-in.

The original spec runs this as a FastAPI app under uvicorn/Gunicorn.
Neither is installable here, so `http.server.ThreadingHTTPServer` plays
that role instead: it does nothing routing- or business-logic-related
itself, only (1) parses the raw request into a `core.http.Request`,
(2) dispatches through the merged `Router`, and (3) turns an `AppError`
or a `Response` into an actual HTTP response, including CORS headers.
Porting this onto real FastAPI means deleting this file and turning
each `router.post(...)` call in the three `build_router` functions
into `@app.post(...)` — the handlers themselves are unchanged.
"""
from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

from app.config import Settings
from app.core.database import Database
from app.core.http import Request, Response, Router
from app.errors import AppError
from app.program.routes import build_router as build_program_router
from app.report.routes import build_router as build_report_router
from app.user.routes import build_router as build_user_router


def build_app_router(db: Database, settings: Settings) -> Router:
    router = Router()
    router.include(build_user_router(db, settings))
    router.include(build_program_router(db, settings))
    router.include(build_report_router(db, settings))
    return router


def make_handler(router: Router, settings: Settings):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "bug-bounty-platform/1.0"

        def _cors_headers(self) -> dict:
            origin = self.headers.get("Origin", "")
            allowed = "*" if not settings.cors_origins else (
                origin if origin in settings.cors_origins else settings.cors_origins[0]
            )
            return {
                "Access-Control-Allow-Origin": allowed,
                "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
                "Access-Control-Allow-Headers": "Content-Type, Authorization",
            }

        def _send_json(self, status: int, payload, extra_headers: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in {**self._cors_headers(), **extra_headers}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _dispatch(self, method: str) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path

            length = int(self.headers.get("Content-Length", 0) or 0)
            raw_body = self.rfile.read(length) if length else b""
            try:
                body = json.loads(raw_body) if raw_body else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "invalid JSON body"}, {})
                return

            match = router.match(method, path)
            if match is None:
                self._send_json(404, {"error": "not found"}, {})
                return
            handler, path_params = match

            headers = {k.lower(): v for k, v in self.headers.items()}
            request = Request(
                method=method, path=path, headers=headers, json=body, path_params=path_params
            )

            try:
                response: Response = handler(request)
            except AppError as exc:
                self._send_json(exc.status_code, {"error": exc.message}, {})
                return
            except Exception as exc:  # pragma: no cover - defensive
                self._send_json(500, {"error": f"internal error: {exc}"}, {})
                return

            self._send_json(response.status, response.body, response.headers)

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            for k, v in self._cors_headers().items():
                self.send_header(k, v)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def do_PATCH(self) -> None:
            self._dispatch("PATCH")

        def log_message(self, fmt: str, *args) -> None:
            sys.stderr.write(f"{self.address_string()} - {fmt % args}\n")

    return Handler


def main() -> None:
    settings = Settings.from_env()
    db = Database(settings.database_path)
    router = build_app_router(db, settings)
    handler_cls = make_handler(router, settings)

    host, port = "127.0.0.1", 8420
    server = ThreadingHTTPServer((host, port), handler_cls)
    print(f"bug-bounty-platform API listening on http://{host}:{port}")
    print(f"Frontend: open frontend/index.html directly, or serve it and point it at this API.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        server.server_close()
        db.close()


if __name__ == "__main__":
    main()
