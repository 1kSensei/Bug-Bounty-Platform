import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from app.core.database import Database
from app.program.models import Program
from app.program.repository import ProgramRepository
from app.report.models import Report
from app.report.repository import ReportRepository
from app.user.models import User, UserRole
from app.user.repository import UserRepository


class UserRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.db = Database(":memory:")
        self.repo = UserRepository(self.db)

    def test_create_and_get_by_id(self):
        user = User(email="a@b.com", username="alice", password_hash="x", role=UserRole.USER.value)
        self.repo.create(user)
        fetched = self.repo.get_by_id(user.id)
        self.assertEqual(fetched.email, "a@b.com")

    def test_get_by_email_and_username(self):
        user = User(email="a@b.com", username="alice", password_hash="x")
        self.repo.create(user)
        self.assertEqual(self.repo.get_by_email("a@b.com").id, user.id)
        self.assertEqual(self.repo.get_by_username("alice").id, user.id)

    def test_missing_user_returns_none(self):
        self.assertIsNone(self.repo.get_by_id("does-not-exist"))

    def test_bump_token_version(self):
        user = User(email="a@b.com", username="alice", password_hash="x")
        self.repo.create(user)
        self.assertEqual(self.repo.get_by_id(user.id).token_version, 0)
        self.repo.bump_token_version(user.id)
        self.assertEqual(self.repo.get_by_id(user.id).token_version, 1)

    def test_duplicate_email_violates_unique_constraint(self):
        self.repo.create(User(email="dup@b.com", username="one", password_hash="x"))
        with self.assertRaises(Exception):
            self.repo.create(User(email="dup@b.com", username="two", password_hash="x"))


class ProgramRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.db = Database(":memory:")
        self.users = UserRepository(self.db)
        self.programs = ProgramRepository(self.db)
        self.company = User(email="c@corp.com", username="corp", password_hash="x", role=UserRole.COMPANY.value)
        self.users.create(self.company)

    def test_create_and_get(self):
        program = Program(company_id=self.company.id, name="Test Program", scope=["*.test.com"])
        self.programs.create(program)
        fetched = self.programs.get_by_id(program.id)
        self.assertEqual(fetched.name, "Test Program")
        self.assertEqual(fetched.scope, ["*.test.com"])  # JSON round-trip preserved

    def test_list_by_company(self):
        self.programs.create(Program(company_id=self.company.id, name="P1"))
        self.programs.create(Program(company_id=self.company.id, name="P2"))
        items = self.programs.list_by_company(self.company.id)
        self.assertEqual(len(items), 2)

    def test_list_active_excludes_inactive(self):
        active = Program(company_id=self.company.id, name="Active", is_active=True)
        inactive = Program(company_id=self.company.id, name="Inactive", is_active=False)
        self.programs.create(active)
        self.programs.create(inactive)
        names = {p.name for p in self.programs.list_active()}
        self.assertIn("Active", names)
        self.assertNotIn("Inactive", names)


class ReportRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.db = Database(":memory:")
        self.users = UserRepository(self.db)
        self.programs = ProgramRepository(self.db)
        self.reports = ReportRepository(self.db)

        self.company = User(email="c@corp.com", username="corp", password_hash="x", role=UserRole.COMPANY.value)
        self.researcher = User(email="r@sec.io", username="researcher", password_hash="x", role=UserRole.USER.value)
        self.users.create(self.company)
        self.users.create(self.researcher)
        self.program = Program(company_id=self.company.id, name="Prog")
        self.programs.create(self.program)

    def test_create_and_get(self):
        report = Report(
            program_id=self.program.id, researcher_id=self.researcher.id,
            title="XSS", description="Reflected XSS in search",
        )
        self.reports.create(report)
        fetched = self.reports.get_by_id(report.id)
        self.assertEqual(fetched.title, "XSS")
        self.assertEqual(fetched.status, "submitted")

    def test_update_status(self):
        report = Report(program_id=self.program.id, researcher_id=self.researcher.id, title="X", description="Y")
        self.reports.create(report)
        self.reports.update_status(report.id, "triaged")
        self.assertEqual(self.reports.get_by_id(report.id).status, "triaged")

    def test_list_by_researcher_and_program(self):
        self.reports.create(Report(program_id=self.program.id, researcher_id=self.researcher.id, title="A", description="d"))
        self.reports.create(Report(program_id=self.program.id, researcher_id=self.researcher.id, title="B", description="d"))
        self.assertEqual(len(self.reports.list_by_researcher(self.researcher.id)), 2)
        self.assertEqual(len(self.reports.list_by_program(self.program.id)), 2)


if __name__ == "__main__":
    unittest.main()
