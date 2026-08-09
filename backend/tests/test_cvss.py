import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from app.cvss import CVSSError, describe_metrics, parse_vector, score_vector, severity_rating


class ParseVectorTests(unittest.TestCase):
    def test_valid_vector_parses(self):
        metrics = parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(metrics["AV"], "N")
        self.assertEqual(metrics["S"], "U")

    def test_missing_prefix_rejected(self):
        with self.assertRaises(CVSSError):
            parse_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_missing_metric_rejected(self):
        with self.assertRaises(CVSSError):
            parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")  # missing A

    def test_invalid_metric_value_rejected(self):
        with self.assertRaises(CVSSError):
            parse_vector("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


class ScoreVectorTests(unittest.TestCase):
    def test_canonical_unauthenticated_rce_is_9_8_critical(self):
        result = score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(result.base_score, 9.8)
        self.assertEqual(result.severity, "Critical")

    def test_scope_changed_full_impact_is_10_0(self):
        result = score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.assertEqual(result.base_score, 10.0)

    def test_no_impact_scores_zero_none(self):
        result = score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
        self.assertEqual(result.base_score, 0.0)
        self.assertEqual(result.severity, "None")

    def test_local_high_complexity_scores_low(self):
        result = score_vector("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
        self.assertTrue(0.0 < result.base_score < 4.0)
        self.assertEqual(result.severity, "Low")

    def test_scores_never_exceed_ten(self):
        result = score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.assertLessEqual(result.base_score, 10.0)

    def test_higher_impact_never_scores_lower(self):
        low = score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
        high = score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertLess(low.base_score, high.base_score)

    def test_scope_changed_requires_different_pr_weights(self):
        # PR:L weighs differently depending on scope -- confirm scope=Changed
        # actually changes the resulting score vs scope=Unchanged for a
        # vector that differs only in PR weighting impact.
        unchanged = score_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
        changed = score_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H")
        self.assertNotEqual(unchanged.base_score, changed.base_score)


class SeverityRatingTests(unittest.TestCase):
    def test_boundaries(self):
        self.assertEqual(severity_rating(0.0), "None")
        self.assertEqual(severity_rating(3.9), "Low")
        self.assertEqual(severity_rating(4.0), "Medium")
        self.assertEqual(severity_rating(6.9), "Medium")
        self.assertEqual(severity_rating(7.0), "High")
        self.assertEqual(severity_rating(8.9), "High")
        self.assertEqual(severity_rating(9.0), "Critical")
        self.assertEqual(severity_rating(10.0), "Critical")


class DescribeMetricsTests(unittest.TestCase):
    def test_labels_are_human_readable(self):
        metrics = parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        labels = describe_metrics(metrics)
        self.assertEqual(labels["AV"], "Network")
        self.assertEqual(labels["C"], "High")


if __name__ == "__main__":
    unittest.main()
