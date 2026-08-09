import http.client
import json
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from http.server import ThreadingHTTPServer

from app.config import Settings
from app.core.database import Database
from server import build_app_router, make_handler

_next_port = [8421]


class APITestBase(unittest.TestCase):
    """Spins up a real HTTP server on a background thread per test class,
    so these tests exercise the full stack -- routing, JSON parsing,
    auth, RBAC, persistence -- exactly as a real client would."""

    @classmethod
    def setUpClass(cls):
        cls.port = _next_port[0]
        _next_port[0] += 1
        cls.settings = Settings(secret_key="api-test-secret")
        cls.db = Database(":memory:")
        router = build_app_router(cls.db, cls.settings)
        handler_cls = make_handler(router, cls.settings)
        cls.server = ThreadingHTTPServer(("127.0.0.1", cls.port), handler_cls)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()  # release the listening socket, not just the serve loop
        cls.db.close()

    def request(self, method, path, body=None, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read())
        conn.close()
        return resp.status, data

    def register(self, email, username, role="user", password="supersecret1"):
        status, data = self.request(
            "POST", "/api/auth/register",
            {"email": email, "username": username, "password": password, "role": role},
        )
        self.assertEqual(status, 201, data)
        return data


class AuthAPITests(APITestBase):
    def test_register_login_me_flow(self):
        reg = self.register("flow@test.com", "flowuser")
        status, me = self.request("GET", "/api/users/me", token=reg["access_token"])
        self.assertEqual(status, 200)
        self.assertEqual(me["user"]["email"], "flow@test.com")

    def test_duplicate_email_conflicts(self):
        self.register("dup@test.com", "dupuser1")
        status, data = self.request(
            "POST", "/api/auth/register",
            {"email": "dup@test.com", "username": "dupuser2", "password": "supersecret1"},
        )
        self.assertEqual(status, 409)

    def test_login_wrong_password_rejected(self):
        self.register("wp@test.com", "wpuser")
        status, data = self.request("POST", "/api/auth/login", {"email": "wp@test.com", "password": "wrong"})
        self.assertEqual(status, 401)

    def test_missing_auth_header_rejected(self):
        status, data = self.request("GET", "/api/users/me")
        self.assertEqual(status, 401)

    def test_refresh_issues_new_access_token(self):
        reg = self.register("ref@test.com", "refuser")
        status, tokens = self.request("POST", "/api/auth/refresh", {"refresh_token": reg["refresh_token"]})
        self.assertEqual(status, 200)
        self.assertIn("access_token", tokens)

    def test_logout_everywhere_revokes_existing_tokens(self):
        reg = self.register("revoke@test.com", "revokeuser")
        status, _ = self.request("POST", "/api/auth/logout-everywhere", token=reg["access_token"])
        self.assertEqual(status, 200)
        status, _ = self.request("GET", "/api/users/me", token=reg["access_token"])
        self.assertEqual(status, 401)

    def test_invalid_registration_rejected(self):
        status, data = self.request(
            "POST", "/api/auth/register",
            {"email": "not-an-email", "username": "ab", "password": "short"},
        )
        self.assertEqual(status, 422)


class ProgramAndReportAPITests(APITestBase):
    def setUp(self):
        self.company = self.register(f"co-{id(self)}@corp.com", f"co{id(self)}", role="company")
        self.researcher = self.register(f"re-{id(self)}@sec.io", f"re{id(self)}", role="user")
        status, program = self.request(
            "POST", "/api/programs",
            {"name": "Test Program", "description": "desc", "scope": ["*.test.com"]},
            token=self.company["access_token"],
        )
        self.assertEqual(status, 201)
        self.program_id = program["id"]

    def submit(self, cvss_vector=None):
        body = {
            "program_id": self.program_id,
            "title": "Vulnerability",
            "description": "A sufficiently long description of the vulnerability found.",
        }
        if cvss_vector:
            body["cvss_vector"] = cvss_vector
        return self.request("POST", "/api/reports", body, token=self.researcher["access_token"])

    def test_researcher_cannot_create_program(self):
        status, data = self.request(
            "POST", "/api/programs", {"name": "Nope"}, token=self.researcher["access_token"]
        )
        self.assertEqual(status, 403)

    def test_submit_report_with_cvss_vector_scores_it_server_side(self):
        status, report = self.submit(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(status, 201)
        self.assertEqual(report["cvss_score"], 9.8)
        self.assertEqual(report["cvss_severity"], "Critical")

    def test_invalid_cvss_vector_rejected(self):
        status, data = self.submit(cvss_vector="not-a-real-vector")
        self.assertEqual(status, 422)

    def test_full_lifecycle_transition(self):
        _, report = self.submit()
        report_id = report["id"]
        for target, expected_status in [("triaged", 200), ("accepted", 200), ("resolved", 200)]:
            status, updated = self.request(
                "PATCH", f"/api/reports/{report_id}", {"status": target}, token=self.company["access_token"]
            )
            self.assertEqual(status, expected_status)
            self.assertEqual(updated["status"], target)

    def test_invalid_transition_rejected(self):
        _, report = self.submit()
        status, data = self.request(
            "PATCH", f"/api/reports/{report['id']}", {"status": "resolved"}, token=self.company["access_token"]
        )
        self.assertEqual(status, 422)

    def test_researcher_cannot_triage_own_report(self):
        _, report = self.submit()
        status, data = self.request(
            "PATCH", f"/api/reports/{report['id']}", {"status": "triaged"}, token=self.researcher["access_token"]
        )
        self.assertEqual(status, 403)

    def test_unrelated_user_cannot_view_report(self):
        _, report = self.submit()
        stranger = self.register(f"stranger-{id(self)}@x.com", f"stranger{id(self)}")
        status, data = self.request("GET", f"/api/reports/{report['id']}", token=stranger["access_token"])
        self.assertEqual(status, 403)


if __name__ == "__main__":
    unittest.main()
