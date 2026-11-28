import unittest
from seclog_lite.report import generate_html


class ReportTests(unittest.TestCase):

    def test_empty_report(self):
        report = generate_html([])
        self.assertIn("No alerts detected", report)

    def test_html_document(self):
        self.assertTrue(
            generate_html([]).startswith("<!DOCTYPE html>")
        )

    def test_alert_details(self):
        alert = {
            "timestamp": "2026-11-28T10:00:05",
            "ip": "192.0.2.1",
            "user": "demo",
            "severity": "high",
            "rule": "possible_password_spraying",
            "mitre": "T1110.003",
            "count": 5
        }
        report = generate_html([alert])
        self.assertIn("192.0.2.1", report)
        self.assertIn("T1110.003", report)

    def test_html_escaping(self):
        alert = {
            "ip": "192.0.2.1",
            "severity": "medium",
            "rule": "test",
            "user": "<script>alert(1)</script>"
        }
        report = generate_html([alert])
        self.assertNotIn("<script>", report)
        self.assertIn("&lt;script&gt;", report)


if __name__ == "__main__":
    unittest.main()
