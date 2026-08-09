import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from app.report.models import ALLOWED_TRANSITIONS, ReportStatus, can_transition


class LifecycleTests(unittest.TestCase):
    def test_submitted_can_go_to_triaged_or_rejected(self):
        self.assertTrue(can_transition("submitted", "triaged"))
        self.assertTrue(can_transition("submitted", "rejected"))

    def test_submitted_cannot_skip_to_accepted_or_resolved(self):
        self.assertFalse(can_transition("submitted", "accepted"))
        self.assertFalse(can_transition("submitted", "resolved"))

    def test_triaged_can_go_to_accepted_or_rejected(self):
        self.assertTrue(can_transition("triaged", "accepted"))
        self.assertTrue(can_transition("triaged", "rejected"))

    def test_accepted_can_only_go_to_resolved_or_rejected(self):
        self.assertTrue(can_transition("accepted", "resolved"))
        self.assertTrue(can_transition("accepted", "rejected"))
        self.assertFalse(can_transition("accepted", "triaged"))

    def test_resolved_and_rejected_are_terminal(self):
        for status in ("resolved", "rejected"):
            for target in (s.value for s in ReportStatus):
                self.assertFalse(can_transition(status, target))

    def test_no_status_transitions_to_itself(self):
        for status in ALLOWED_TRANSITIONS:
            self.assertFalse(can_transition(status, status))

    def test_unknown_status_has_no_valid_transitions(self):
        self.assertFalse(can_transition("not-a-real-status", "triaged"))


if __name__ == "__main__":
    unittest.main()
