#!/usr/bin/env python3
"""bug-bounty-platform demo — walks the full report lifecycle over a
real HTTP server (stdlib only, no dependencies to install).

Registers a company, a researcher, and an admin; creates a bounty
program; submits a vulnerability report with a real CVSS vector
(server-side scored); walks it through triage -> accept -> resolve;
and demonstrates the RBAC and lifecycle guardrails actually rejecting
the moves they're supposed to.

Run with:  python3 examples/demo.py
"""
from __future__ import annotations

import http.client
import json
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend" / "src"))

from http.server import ThreadingHTTPServer

from app.config import Settings
from app.core.database import Database
from server import build_app_router, make_handler

HOST, PORT = "127.0.0.1", 8420


def header(title: str) -> None:
    print(f"\n{'=' * 70}\n {title}\n{'=' * 70}")


class Client:
    def __init__(self, host: str, port: int) -> None:
        self.host, self.port = host, port

    def request(self, method: str, path: str, body=None, token=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=3)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read())
        conn.close()
        return resp.status, data

    def show(self, label: str, method: str, path: str, body=None, token=None, expect: int = None):
        status, data = self.request(method, path, body, token)
        marker = "OK " if (expect is None or status == expect) else "!! "
        print(f"{marker}[{status}] {label}")
        if status >= 400:
            print(f"      -> {data.get('error')}")
        return status, data


def main() -> None:
    settings = Settings(secret_key="demo-secret")
    db = Database(":memory:")
    router = build_app_router(db, settings)
    handler_cls = make_handler(router, settings)
    server = ThreadingHTTPServer((HOST, PORT), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.2)

    c = Client(HOST, PORT)

    try:
        header("1. Register three accounts: a company, a researcher, an admin")
        _, company = c.show(
            "register company 'Acme Corp'", "POST", "/api/auth/register",
            {"email": "security@acme.com", "username": "acme_corp", "password": "supersecret1", "role": "company"},
            expect=201,
        )
        _, researcher = c.show(
            "register researcher 'alice'", "POST", "/api/auth/register",
            {"email": "alice@researcher.io", "username": "alice", "password": "supersecret1", "role": "user"},
            expect=201,
        )
        _, admin = c.show(
            "register admin 'root'", "POST", "/api/auth/register",
            {"email": "root@platform.io", "username": "root", "password": "supersecret1", "role": "admin"},
            expect=201,
        )
        company_tok, researcher_tok, admin_tok = (
            company["access_token"], researcher["access_token"], admin["access_token"]
        )

        header("2. Company creates a bounty program")
        _, program = c.show(
            "create program 'Acme Web App'", "POST", "/api/programs",
            {"name": "Acme Web App", "description": "Main web app", "scope": ["*.acme.com"]},
            token=company_tok, expect=201,
        )
        program_id = program["id"]

        c.show(
            "researcher tries to create a program (should be blocked)",
            "POST", "/api/programs", {"name": "Nope"}, token=researcher_tok, expect=403,
        )

        header("3. Researcher submits a report; CVSS is scored server-side")
        _, report = c.show(
            "submit 'SQL Injection in login endpoint'", "POST", "/api/reports",
            {
                "program_id": program_id,
                "title": "SQL Injection in login endpoint",
                "description": "The /login endpoint concatenates the username parameter directly into a SQL query.",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            },
            token=researcher_tok, expect=201,
        )
        print(f"      -> CVSS {report['cvss_score']} ({report['cvss_severity']}), status={report['status']}")
        report_id = report["id"]

        header("4. Guardrails: RBAC and the lifecycle state machine")
        c.show(
            "researcher tries to triage their own report (should be blocked)",
            "PATCH", f"/api/reports/{report_id}", {"status": "triaged"}, token=researcher_tok, expect=403,
        )
        c.show(
            "company tries submitted -> resolved directly (invalid transition)",
            "PATCH", f"/api/reports/{report_id}", {"status": "resolved"}, token=company_tok, expect=422,
        )

        header("5. Company walks the report through its real lifecycle")
        for target in ("triaged", "accepted", "resolved"):
            c.show(f"transition -> {target}", "PATCH", f"/api/reports/{report_id}",
                   {"status": target}, token=company_tok, expect=200)

        header("6. Access control: an unrelated researcher can't view the report")
        _, bob = c.show(
            "register unrelated researcher 'bob'", "POST", "/api/auth/register",
            {"email": "bob@researcher.io", "username": "bob", "password": "supersecret1", "role": "user"},
            expect=201,
        )
        c.show(
            "bob tries to view alice's report (should be blocked)",
            "GET", f"/api/reports/{report_id}", token=bob["access_token"], expect=403,
        )
        c.show(
            "admin can view any report",
            "GET", f"/api/reports/{report_id}", token=admin_tok, expect=200,
        )

        header("7. Token refresh and instant revocation")
        _, tokens = c.show(
            "refresh access token", "POST", "/api/auth/refresh",
            {"refresh_token": researcher["refresh_token"]}, expect=200,
        )
        c.show("logout-everywhere (bumps token_version)", "POST",
               "/api/auth/logout-everywhere", token=researcher_tok, expect=200)
        c.show(
            "old access token is now rejected, even though it hasn't expired",
            "GET", "/api/users/me", token=researcher_tok, expect=401,
        )

        print("\nDone. Full spec (endpoints, config, architecture) is in README.md.")
    finally:
        server.shutdown()
        server.server_close()
        db.close()


if __name__ == "__main__":
    main()
